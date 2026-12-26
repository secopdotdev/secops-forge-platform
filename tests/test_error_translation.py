"""Tests for shared/troubleshooter.py's MSAL/AADSTS-layer classification and
translation (gap-069, fix-081 timeouts, gap-068 taxonomy) -- and the end-to-end
proof that one real MSAL failure travels classifier -> translator -> ring
buffer -> /api/logs as a single short sentence (the tracer).

Follows tests/test_classifier.py's class-per-concern layout.
"""
from __future__ import annotations

import logging
from unittest.mock import MagicMock, patch

import pytest
from httpx import ASGITransport, AsyncClient

import api.pim as pim
from server import app
from shared.log_ring import RingBufferHandler
from shared.troubleshooter import (
    ErrorClass,
    classify_msal_result,
    extract_aadsts_code,
    msal_log_extra,
    taxonomy_label,
    translate_error,
    ui_status_for,
)
from tests.forge_client import forge_headers

# The full gap-068 taxonomy members that have fixed user-facing
# copy -- the pre-existing seven REST-layer members deliberately do
# NOT appear there (see shared/troubleshooter.py's _TAXONOMY_COPY docstring),
# EXCEPT SCOPE_MISSING, which the MSAL path (AADSTS53003) reaches too and so
# gets its own entry distinct from the REST-layer meaning of the same enum
# member (2026-10-13 addition).
_TAXONOMY_CLASSES_WITH_COPY = [
    ErrorClass.MSAL_STALE_TOKEN,
    ErrorClass.MSAL_TENANT_STALE,
    ErrorClass.MSAL_CONFIG_MISSING,
    ErrorClass.SCOPE_MISSING,
    ErrorClass.RO_LOCKED,
    ErrorClass.RO_MECHANISM_FAILED,
    ErrorClass.RW_UNLOCK_REFUSED,
    ErrorClass.TENANT_UNREACHABLE,
    ErrorClass.TENANT_DEGRADED,
    ErrorClass.TENANT_PROBE_TIMEOUT,
]

# A real MSAL AADSTS50076 interaction_required result dict (the
# grounded shape) -- the multi-line STS blob no translated string
# may ever contain a fragment of.
_AADSTS50076_DESC = (
    "AADSTS50076: Due to a configuration change made by your administrator...\r\n"
    "Trace ID: 11111111-1111-1111-1111-111111111111\r\n"
    "Correlation ID: 22222222-2222-2222-2222-222222222222\r\n"
    "Timestamp: 2026-08-08 12:00:00Z"
)
_AADSTS50076_RESULT = {"error": "interaction_required", "error_description": _AADSTS50076_DESC}


@pytest.fixture
async def client():
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test", headers=forge_headers()) as c:
        yield c


class TestClassifyMsalResult:
    def test_aadsts50076_classifies_msal_stale_token(self):
        assert classify_msal_result(_AADSTS50076_RESULT) == ErrorClass.MSAL_STALE_TOKEN

    def test_none_result_is_not_an_error(self):
        # Pure acquire_token_silent cache miss -- not a failure.
        assert classify_msal_result(None) is None

    def test_no_error_key_is_not_an_error(self):
        # Successful acquisition -- not a failure.
        assert classify_msal_result({"access_token": "x"}) is None

    def test_empty_dict_is_not_an_error(self):
        assert classify_msal_result({}) is None


class TestTranslateError:
    def test_msal_stale_token_copy_is_short_and_scrubbed(self):
        msg = translate_error(ErrorClass.MSAL_STALE_TOKEN)
        assert len(msg) < 200
        assert "Trace ID" not in msg
        assert "Correlation ID" not in msg
        assert msg  # non-empty

    def test_aadsts_code_appended_when_supplied(self):
        msg = translate_error(ErrorClass.MSAL_STALE_TOKEN, aadsts_code="AADSTS50076")
        assert msg.endswith("AADSTS50076")

    def test_no_code_appended_when_absent(self):
        msg = translate_error(ErrorClass.MSAL_STALE_TOKEN)
        assert "AADSTS" not in msg


class TestRootCauseAndSolutionCopy:
    """Operator directive 2026-10-13: every taxonomy copy line must name a
    root cause and, where one exists, a concrete solution/next step -- not
    just restate "X failed". One keyword assertion per class is enough to
    pin the shape without over-fitting exact wording."""

    def test_msal_tenant_stale_names_conditional_access_and_the_fix(self):
        msg = translate_error(ErrorClass.MSAL_TENANT_STALE, tenant_name="Contoso")
        assert "Conditional Access" in msg
        assert "Re-authenticate" in msg or "re-authenticate" in msg

    def test_msal_config_missing_reads_correctly_with_a_reason_phrase_detail(self):
        # Regression: the old template was "{detail} is missing", which read as
        # nonsense ("Key Vault access denied is missing") when detail is a
        # reason phrase rather than the name of a missing config value -- this
        # is exactly how shared/secrets.py's two RO-unlock call sites use it.
        msg = translate_error(ErrorClass.MSAL_CONFIG_MISSING, detail="Key Vault access denied")
        assert "Key Vault access denied is missing" not in msg
        assert "Key Vault access denied" in msg
        assert "admin consent" in msg
        assert "administrator" in msg

    def test_scope_missing_names_conditional_access_or_permission_and_the_fix(self):
        msg = translate_error(ErrorClass.SCOPE_MISSING, aadsts_code="AADSTS53003")
        assert "Conditional Access" in msg or "permission" in msg
        assert msg.endswith("AADSTS53003")

    def test_tenant_unreachable_names_cause_and_a_next_step(self):
        msg = translate_error(ErrorClass.TENANT_UNREACHABLE, tenant_name="Contoso")
        assert "isn't registered" in msg
        assert "administrator" in msg or "Verify" in msg

    def test_ro_mechanism_failed_gives_a_retry_or_escalation_path(self):
        msg = translate_error(ErrorClass.RO_MECHANISM_FAILED, detail="wrong passphrase")
        assert "wrong passphrase" in msg
        assert "retry" in msg.lower() or "administrator" in msg

    def test_rw_unlock_refused_names_the_non_interactive_cause(self):
        msg = translate_error(ErrorClass.RW_UNLOCK_REFUSED)
        assert "interactive" in msg.lower()


class TestTaxonomyLabel:
    def test_mapped_class_returns_its_short_label(self):
        assert taxonomy_label(ErrorClass.MSAL_TENANT_STALE) == "Tenant sign-in stale"

    def test_unmapped_class_falls_back_to_title_cased_value(self):
        assert taxonomy_label(ErrorClass.UNCLASSIFIED) == "Unclassified"


class TestMsalLogExtra:
    def test_carries_code_class_and_label(self):
        extra = msal_log_extra(ErrorClass.MSAL_TENANT_STALE, aadsts_code="AADSTS70043")
        assert extra["aadsts_code"] == "AADSTS70043"
        assert extra["error_class"] == "msal_tenant_stale"
        assert extra["error_label"] == "Tenant sign-in stale"
        assert extra["ui_status"] == ui_status_for(ErrorClass.MSAL_TENANT_STALE)
        assert extra["ui_concept"] == "msal-msal_tenant_stale"

    def test_code_defaults_to_none_when_absent(self):
        extra = msal_log_extra(ErrorClass.MSAL_TENANT_STALE)
        assert extra["aadsts_code"] is None

    def test_ui_status_override_wins_over_taxonomy_default(self):
        # MSAL_STALE_TOKEN's taxonomy default is "warn" -- a call site for an
        # outright-failed interactive attempt may need "fail" regardless.
        assert ui_status_for(ErrorClass.MSAL_STALE_TOKEN) == "warn"
        extra = msal_log_extra(ErrorClass.MSAL_STALE_TOKEN, ui_status="fail")
        assert extra["ui_status"] == "fail"

    def test_ui_concept_override_wins_over_default(self):
        extra = msal_log_extra(ErrorClass.MSAL_TENANT_STALE, ui_concept="auth-status-tenant-x")
        assert extra["ui_concept"] == "auth-status-tenant-x"


class TestClassifyMsalResultTaxonomy:
    """The full AADSTS-code table, specific-before-generic ordering."""

    def test_aadsts65002_is_msal_config_missing(self):
        result = {"error": "invalid_client", "error_description": "AADSTS65002: consent required"}
        assert classify_msal_result(result) == ErrorClass.MSAL_CONFIG_MISSING

    def test_aadsts700016_is_tenant_unreachable(self):
        result = {"error": "invalid_client", "error_description": "AADSTS700016: app not found"}
        assert classify_msal_result(result) == ErrorClass.TENANT_UNREACHABLE

    def test_aadsts500011_is_msal_resource_not_found(self):
        result = {"error": "invalid_resource", "error_description": "AADSTS500011: resource not found"}
        assert classify_msal_result(result) == ErrorClass.MSAL_RESOURCE_NOT_FOUND

    def test_aadsts900971_is_msal_redirect_uri_missing(self):
        result = {"error": "invalid_request", "error_description": "AADSTS900971: No reply address provided."}
        assert classify_msal_result(result) == ErrorClass.MSAL_REDIRECT_URI_MISSING

    @pytest.mark.parametrize("raw,code,needles", [
        ({"error": "invalid_request", "error_description": "AADSTS900971: No reply address provided."},
         "AADSTS900971", ("redirect URI", "http://localhost", "Allow public client flows")),
        ({"error": "invalid_resource", "error_description": "AADSTS500011: The resource principal named "
          "https://graph.microsoft.com/v1.0 was not found in the tenant"},
         "AADSTS500011", ("https://<resource>/.default", "service principal")),
    ])
    def test_new_codes_translate_to_one_concise_fix_line(self, raw, code, needles):
        cls = classify_msal_result(raw)
        msg = translate_error(cls, aadsts_code=extract_aadsts_code(raw["error_description"]))
        assert "Fix:" in msg and len(msg) <= 200 and "\n" not in msg
        assert msg.endswith(code)
        for n in needles:
            assert n in msg
        assert taxonomy_label(cls) != cls.value.replace("_", " ").title()

    def test_aadsts70043_is_msal_tenant_stale(self):
        result = {"error": "invalid_grant", "error_description": "AADSTS70043: bad token due to sign-in frequency"}
        assert classify_msal_result(result) == ErrorClass.MSAL_TENANT_STALE

    def test_aadsts53003_is_scope_missing(self):
        result = {"error": "invalid_grant", "error_description": "AADSTS53003: CA blocked"}
        assert classify_msal_result(result) == ErrorClass.SCOPE_MISSING

    def test_invalid_grant_with_no_recognizable_code_is_msal_stale_token(self):
        result = {"error": "invalid_grant", "error_description": "The refresh token has expired."}
        assert classify_msal_result(result) == ErrorClass.MSAL_STALE_TOKEN

    def test_aadsts70043_inside_invalid_grant_resolves_to_specific_class(self):
        # Proves specific-before-generic ordering: AADSTS70043 embedded inside an
        # invalid_grant response must NOT be swallowed by the generic invalid_grant
        # entry (which alone would resolve to MSAL_STALE_TOKEN).
        result = {
            "error": "invalid_grant",
            "error_description": (
                "AADSTS70043: The refresh token has expired due to sign-in "
                "frequency checks by conditional access."
            ),
        }
        assert classify_msal_result(result) == ErrorClass.MSAL_TENANT_STALE


class TestTaxonomyCopyCompleteness:
    @pytest.mark.parametrize("cls", _TAXONOMY_CLASSES_WITH_COPY)
    def test_every_taxonomy_class_has_nonempty_copy(self, cls):
        msg = translate_error(cls)
        assert isinstance(msg, str)
        assert msg.strip()
        assert "Trace ID" not in msg
        assert "Correlation ID" not in msg

    def test_msal_stale_token_self_heal_pending_variant(self):
        pending = translate_error(ErrorClass.MSAL_STALE_TOKEN, self_heal_pending=True)
        failed = translate_error(ErrorClass.MSAL_STALE_TOKEN, self_heal_pending=False)
        assert pending != failed
        assert "refreshing automatically" in pending.lower()


class TestUiStatusFor:
    _ACCEPTED = {"pass", "warn", "fail"}

    @pytest.mark.parametrize("cls", _TAXONOMY_CLASSES_WITH_COPY)
    def test_returns_accepted_ring_buffer_value(self, cls):
        assert ui_status_for(cls) in self._ACCEPTED

    def test_unmapped_class_falls_back_to_fail(self):
        assert ui_status_for(ErrorClass.UNCLASSIFIED) in self._ACCEPTED


class TestExtractAadstsCode:
    def test_extracts_first_code(self):
        assert extract_aadsts_code(_AADSTS50076_DESC) == "AADSTS50076"

    def test_none_when_absent(self):
        assert extract_aadsts_code("no code in this text") is None

    def test_none_on_empty_string(self):
        assert extract_aadsts_code("") is None


class TestAuthLoginEndToEndTracer:
    """One real MSAL sign-in failure travels classifier -> translator -> ring
    buffer -> /api/logs as a single short sentence (tracer proof).

    Drives the REAL api/pim.py auth_login route via the ASGI client with a
    patched _build_app whose acquire_token_interactive returns the AADSTS50076
    error dict -- not a unit test of the classifier alone.
    """

    async def test_aadsts_failure_reaches_ring_buffer_translated(self, client, monkeypatch, caplog):
        monkeypatch.setenv("AZURE_CLIENT_ID", "client-abc")

        home_app = MagicMock(name="home_app")
        home_app.get_accounts.return_value = []  # no cached account -> interactive path
        home_app.acquire_token_interactive.return_value = _AADSTS50076_RESULT

        # Directly-instantiated RingBufferHandler attached to api.pim's own
        # logger (NOT the root logger) so this test asserts what actually lands
        # in the buffer without mutating global logging state.
        ring = RingBufferHandler()
        pim_logger = logging.getLogger("api.pim")
        pim_logger.addHandler(ring)
        prev_level = pim_logger.level
        pim_logger.setLevel(logging.INFO)
        try:
            with caplog.at_level(logging.ERROR, logger="api.pim"):
                with patch.object(pim, "_build_app", return_value=home_app):
                    r = await client.post("/api/pim/auth/login")
        finally:
            pim_logger.removeHandler(ring)
            pim_logger.setLevel(prev_level)

        assert r.status_code == 401
        translated = r.json()["detail"]["message"]
        assert len(translated) < 200
        assert "Trace ID" not in translated
        assert "Correlation ID" not in translated

        # Raw STS text is still recoverable from the server transcript (caplog
        # captures every api.pim ERROR record, translated or not).
        raw_messages = [rec.getMessage() for rec in caplog.records]
        assert any("Trace ID" in m for m in raw_messages), (
            "raw STS text must still be logged server-side for support escalation"
        )

        # The translated record carries ui_concept/ui_status via `extra` on the
        # raw LogRecord (RingBufferHandler.emit() does not expose ui_concept in
        # its stored entry -- caplog is the right tool for asserting the extra).
        concept_records = [rec for rec in caplog.records if getattr(rec, "ui_concept", None)]
        assert concept_records, "expected a log record carrying ui_concept"
        assert concept_records[0].ui_concept.startswith("msal-")
        assert concept_records[0].ui_status == "fail"

        # And the translated message actually reached the ring buffer's
        # admitted UI feed -- fail status, short, no raw STS text.
        buffered = ring.since(0)
        assert any(
            e["ui_status"] == "fail" and len(e["message"]) < 200
            for e in buffered
        )
        assert not any(
            "Trace ID" in e["message"] or "Correlation ID" in e["message"]
            for e in buffered
        )

        # The structured taxonomy fields (code/class/label) travel alongside the
        # translated message too, so the Activity Log UI can badge them rather
        # than re-parsing the sentence -- this is what the UI needs to show the
        # AADSTS code, descriptive error name, and message together.
        failed = [e for e in buffered if e["ui_status"] == "fail"]
        assert any(e["aadsts_code"] == "AADSTS50076" for e in failed)
        assert any(e["error_class"] == "msal_stale_token" for e in failed)
        assert any(e["error_label"] == "Sign-in expired" for e in failed)
