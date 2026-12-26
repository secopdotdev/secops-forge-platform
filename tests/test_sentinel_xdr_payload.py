"""Contract checks for safe Sentinel to Graph detection mapping."""
import hashlib

import pytest  # pyright: ignore[reportMissingImports] — installed in test environment

from shared.sentinel_xdr.payload import PayloadError, build_detection_payload, compare_existing


QUERY = "// VERDICT: EXACT\n// WARNING: review\nDeviceEvents | take 1\n// keep this comment\n"


def row(query=QUERY, **changes):
    value = {
        "source_rule_id": "00000000-0000-0000-0000-000000000001",
        "display_name": "Rule", "kind": "Scheduled", "translation_verdict": "EXACT",
        "query_sha256": hashlib.sha256(query.encode()).hexdigest(),
        "source": {"queryFrequency": "PT1H", "queryPeriod": "PT1H", "severity": "Medium"},
    }
    value.update(changes)
    return value


def payload(value=None, query=QUERY, *, enable=False, allow_approximate=False,
            frequency=None, accept_unvalidated=True, accept_lookback=True, tenant_id="tenant-a"):
    return build_detection_payload(value or row(query), query, enable=enable,
                                   allow_approximate=allow_approximate, frequency=frequency,
                                   accept_unvalidated=accept_unvalidated,
                                   accept_lookback=accept_lookback, tenant_id=tenant_id)


def rejects(outcome, value=None, query=QUERY, **options):
    with pytest.raises(PayloadError) as caught:
        payload(value, query, **options)
    assert caught.value.outcome == outcome
    assert caught.value.detail


def test_minimal_scheduled_payload_removes_only_leading_translator_header():
    assert payload() == {
        "id": "00000000-0000-0000-0000-000000000001", "displayName": "Rule",
        "status": "disabled", "queryCondition": {"queryText": "DeviceEvents | take 1\n// keep this comment\n"},
        "schedule": {"frequency": "PT1H"},
        "detectionAction": {"alertTemplate": {"title": "Rule", "severity": "medium"}},
    }


def test_queryless_and_unsupported_translation_never_upload():
    rejects("skipped_no_query", row("", query_sha256=None), query="")
    rejects("unsupported_translation", row(translation_verdict="UNSUPPORTED"))


@pytest.mark.parametrize("kind", ["NRT", "Fusion", "MicrosoftSecurityIncidentCreation"])
def test_only_scheduled_kind_is_supported_even_with_override(kind):
    rejects("unsupported_schedule", row(kind=kind), frequency="PT3H")


@pytest.mark.parametrize("frequency", [None, "PT2H"])
def test_unknown_or_missing_source_frequency_needs_supported_override(frequency):
    rejects("unsupported_schedule", row(source={"queryFrequency": frequency, "severity": "Medium"}))
    assert payload(row(source={"queryFrequency": frequency, "severity": "Medium"}), frequency="P1D")["schedule"] == {"frequency": "P1D"}


def test_unknown_override_is_rejected():
    rejects("unsupported_schedule", frequency="PT2H")


def test_missing_severity_and_unmapped_lookback_are_rejected():
    rejects("validation_error", row(source={"queryFrequency": "PT1H"}))
    rejects("validation_error", accept_lookback=False)


def test_exact_verdict_does_not_imply_target_validation():
    rejects("unvalidated_query", accept_unvalidated=False)
    rejects("unvalidated_query", enable=True)


def test_enable_needs_target_validation_and_same_digest_and_tenant():
    valid = row(target_validation={"state": "validated", "tenant_id": "tenant-a",
                                   "query_sha256": hashlib.sha256(QUERY.encode()).hexdigest()})
    assert payload(valid, enable=True, accept_unvalidated=False)["status"] == "enabled"
    rejects("unvalidated_query", row(target_validation={**valid["target_validation"], "tenant_id": "tenant-b"}), enable=True)
    rejects("unvalidated_query", row(target_validation={**valid["target_validation"], "query_sha256": "wrong"}), enable=True)
    rejects("unvalidated_query", row(target_validation={**valid["target_validation"], "state": "schema_warning"}), enable=True)


def test_approximate_enable_needs_both_validation_and_acknowledgement():
    valid = row(translation_verdict="APPROXIMATE", target_validation={
        "state": "validated", "tenant_id": "tenant-a", "query_sha256": hashlib.sha256(QUERY.encode()).hexdigest()})
    rejects("unsupported_translation", valid, enable=True)
    assert payload(valid, enable=True, allow_approximate=True)["status"] == "enabled"


def test_query_digest_must_match_verified_file():
    rejects("validation_error", row(query_sha256="wrong"))


def test_safe_optional_alert_fields_and_tactics():
    source = {"queryFrequency": "PT1H", "severity": "HIGH", "description": "Description",
              "recommendedActions": "Investigate", "tactics": ["Execution"], "techniques": ["T1059.001"]}
    body = payload(row(source=source))
    assert body["description"] == "Description"
    assert body["detectionAction"]["alertTemplate"] == {
        "title": "Rule", "severity": "high", "description": "Description",
        "recommendedActions": "Investigate",
        "tactics": [{"tactic": "Execution", "techniques": [{"technique": "T1059.001"}]}],
    }


def test_unsupported_metadata_is_reported():
    rejects("validation_error", row(source={"queryFrequency": "PT1H", "severity": "Medium", "tactics": ["Invented"]}))
    rejects("validation_error", row(source={"queryFrequency": "PT1H", "severity": "Medium", "tactics": ["Execution"], "techniques": ["invented"]}))
    rejects("validation_error", row(source={"queryFrequency": "PT1H", "severity": "Medium", "recommendedActions": ["one"]}))


@pytest.mark.parametrize("name", ["tactics", "techniques"])
@pytest.mark.parametrize("malformed", [False, 0, ""])
def test_falsy_non_list_mitre_metadata_is_rejected(name, malformed):
    rejects("validation_error", row(source={"queryFrequency": "PT1H", "severity": "Medium", name: malformed}))


def test_existing_record_compares_emitted_fields_and_ignores_read_only_fields():
    expected = payload()
    actual = {**expected, "createdDateTime": "2026-09-25", "detectionAction": {
        "alertTemplate": {**expected["detectionAction"]["alertTemplate"], "@odata.type": "#microsoft.graph.security.alertTemplate"}}}
    assert compare_existing(expected, actual)
    for drift in (
        {"id": "different"}, {"displayName": "Different"}, {"status": "enabled"},
        {"queryCondition": {"queryText": "different"}}, {"schedule": {"frequency": "PT3H"}},
        {"detectionAction": {"alertTemplate": {"title": "Different", "severity": "medium"}}},
    ):
        assert not compare_existing(expected, {**actual, **drift})


def test_existing_tactics_ignore_read_only_fields_inside_arrays():
    source = {"queryFrequency": "PT1H", "severity": "High", "tactics": ["Execution"],
              "techniques": ["T1059.001"]}
    expected = payload(row(source=source))
    actual = {**expected, "detectionAction": {"alertTemplate": {
        **expected["detectionAction"]["alertTemplate"],
        "tactics": [{"tactic": "Execution", "@odata.type": "#microsoft.graph.security.mitreTactic",
                     "techniques": [{"technique": "T1059.001", "@odata.type": "#microsoft.graph.security.mitreTechnique"}]}]}}}
    assert compare_existing(expected, actual)


def test_existing_comparison_requires_identifiers():
    assert not compare_existing({}, {})


@pytest.mark.parametrize("field,value", [
    ("description", "Unexpected"), ("recommendedActions", "Unexpected"),
    ("tactics", [{"tactic": "Execution"}]), ("entityMappings", {"hosts": [{"deviceIdColumn": "DeviceId"}]}),
])
def test_existing_extra_writable_alert_metadata_is_drift(field, value):
    expected = payload()
    alert = {**expected["detectionAction"]["alertTemplate"], field: value}
    actual = {**expected, "detectionAction": {"alertTemplate": alert}}
    assert not compare_existing(expected, actual)


def test_existing_extra_top_level_description_is_drift():
    expected = payload()
    assert not compare_existing(expected, {**expected, "description": "Unexpected"})


def test_existing_extra_techniques_are_drift():
    expected = payload(row(source={"queryFrequency": "PT1H", "severity": "Medium", "tactics": ["Execution"]}))
    alert = {**expected["detectionAction"]["alertTemplate"]}
    alert["tactics"] = [{"tactic": "Execution", "techniques": [{"technique": "T1059.001"}]}]
    assert not compare_existing(expected, {**expected, "detectionAction": {"alertTemplate": alert}})


@pytest.mark.parametrize("field,value", [
    ("automatedActions", {"deviceActions": [{"action": "isolate"}]}),
    ("organizationalScope", {"deviceGroups": ["other-group"]}),
])
def test_existing_extra_detection_actions_are_drift(field, value):
    expected = payload()
    action = {**expected["detectionAction"], field: value}
    assert not compare_existing(expected, {**expected, "detectionAction": action})
