"""Source-level drift guard for docs/app-prototype.html's RW group-mechanism frontend
wiring.

This module is a STATIC source-inspection test suite — it greps/regex-matches the
frontend's JavaScript source text, it does NOT execute it (no headless browser, no
DOM, no real SSE stream). It exists to catch a future edit silently regressing the
mechanism branch (e.g. someone "cleaning up" unlockRwPrompt() and dropping the
`rwState.mechanism === 'group'` check, or the `mechanism` default disappearing from
one of the rwState reset literals). Passing this suite is NOT shippable proof that
the RW group unlock actually works end-to-end in a real browser
("`pytest` passing is NOT shippable proof for FORGE UI changes"); the only valid
verification is the full package -> sign -> uninstall -> reinstall -> launch-as-
Windows-app -> live-Playwright-browser cycle documented in
docs/live-validation-process.md (that document is not part of this repository).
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


def test_unlock_rw_prompt_branches_on_group_mechanism_before_modal_markup(app_html):
    body = _extract_function_body(app_html, "unlockRwPrompt")
    assert "rwState.mechanism" in body
    assert "'group'" in body
    # The group branch must dispatch to unlockRwGroup() and return BEFORE the
    # passphrase-modal markup (`rw-pw` input / `rw-modal-in` class) is ever built --
    # No mechanism picker, ever.
    group_branch = re.search(
        r"rwState\.mechanism\s*===\s*'group'\s*\)\s*\{\s*unlockRwGroup\(\);\s*return;\s*\}",
        body,
    )
    assert group_branch, "unlockRwPrompt() must return immediately after dispatching to unlockRwGroup()"
    assert group_branch.end() < body.index("rw-pw"), (
        "the group-mechanism branch must appear before the passphrase modal's input markup"
    )


def test_unlock_rw_group_exists_targets_endpoint_and_routes_failures_through_activity_log(app_html):
    body = _extract_function_body(app_html, "unlockRwGroup")
    assert "/api/secrets/unlock-rw-group" in body
    assert "Unlocking…" in body or "Unlocking..." in body
    assert "addLog('err'" in body


def test_rw_state_initializer_and_every_reset_literal_carry_mechanism(app_html):
    # The declaration `let rwState = {...}` and both reset literals inside
    # refreshRwStatus() (`rwState={...}` on server-offline, `rwState = {...}` in the
    # catch block) must all default `mechanism` explicitly -- a transient
    # server-offline/status-error blip must never silently drop into the group
    # no-modal flow for a password-armed host.
    reset_sites = re.findall(r"rwState\s*=\s*\{[^}]*\}", app_html)
    assert len(reset_sites) >= 3, (
        f"expected >= 3 rwState reset literals (initializer + 2 refreshRwStatus() resets), "
        f"found {len(reset_sites)}"
    )
    for site in reset_sites:
        assert "mechanism" in site, f"rwState reset literal missing mechanism field: {site}"


def test_rw_modal_device_code_open_exists_and_reuses_ro_copy_field(app_html):
    body = _extract_function_body(app_html, "rwModalDeviceCodeOpen")
    assert "roCopyFieldHtml" in body
    # Container chrome reuses the existing amber RW modal classes -- no new class introduced.
    assert "rw-modal" in body
    assert "rw-modal-h" in body
    assert "rw-modal-sub" in body
    assert "rw-modal-btns" in body
    assert "rw-modal-err" in body
    # RO's existing "Connecting…" copy is reused verbatim, not reworded.
    assert "Connecting…" in body or "Connecting..." in body


def test_no_new_cyan_usage_beyond_the_copy_field_hover_exception(app_html):
    # Color: the RW tier stays amber everywhere except the copy-field's
    # internal hover state (an existing --cyan rule on .ro-modal-copy:hover, reused
    # unchanged by the cloned URL/Code fields). Neither new RW function should
    # introduce its own --cyan reference beyond that one documented exception.
    for fn_name in ("unlockRwGroup", "rwModalDeviceCodeOpen"):
        body = _extract_function_body(app_html, fn_name)
        count = body.count("--cyan")
        assert count <= 1, f"{fn_name}() references --cyan {count} times (expected at most 1): {body}"


def test_password_mechanism_path_unchanged(app_html):
    # rwModalSubmit() must still POST to the original password-unlock endpoint and the
    # passphrase modal must still use its original input element id -- the password
    # mechanism's flow was not restructured by this plan.
    submit_body = _extract_function_body(app_html, "rwModalSubmit")
    assert "/api/secrets/unlock-rw'" in submit_body
    prompt_body = _extract_function_body(app_html, "unlockRwPrompt")
    assert 'id="rw-pw"' in prompt_body or "id='rw-pw'" in prompt_body


def test_module_docstring_names_live_validation_as_real_proof():
    # A cheap, load-bearing self-check: this file's own module docstring must point
    # at the real proof path so a future reader doesn't mistake a green pytest run
    # for shippable FORGE UI verification.
    docstring = __doc__ or ""
    assert "docs/live-validation-process.md" in docstring
