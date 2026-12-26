"""Pure, conservative mapping from a bridge row to a Graph beta detection rule."""
from __future__ import annotations

import hashlib
import re
from typing import Any

FREQUENCIES = frozenset({"PT1H", "PT3H", "PT12H", "P1D"})
SEVERITIES = frozenset({"informational", "low", "medium", "high"})
TACTICS = frozenset({
    "Reconnaissance", "ResourceDevelopment", "InitialAccess", "Execution", "Persistence",
    "PrivilegeEscalation", "DefenseEvasion", "CredentialAccess", "Discovery",
    "LateralMovement", "Collection", "CommandAndControl", "Exfiltration", "Impact",
})
TECHNIQUE = re.compile(r"T\d{4}(?:\.\d{3})?\Z", re.ASCII)


def _without_translator_header(query: str) -> str:
    lines = query.splitlines(keepends=True)
    while lines and lines[0].lstrip().startswith(("// VERDICT:", "// WARNING:")):
        lines.pop(0)
    return "".join(lines)


class PayloadError(ValueError):
    """A stable per-rule stage outcome with a bounded, human-readable reason."""

    def __init__(self, outcome: str, detail: str) -> None:
        self.outcome = outcome
        self.detail = detail[:300]
        super().__init__(f"{outcome}: {self.detail}")


def _text_metadata(source: dict, name: str) -> str | None:
    value = source.get(name)
    if value is None or value == "":
        return None
    if not isinstance(value, str):
        raise PayloadError("validation_error", f"unsupported {name} metadata")
    return value


def _tactics(source: dict) -> list[dict[str, Any]] | None:
    raw_tactics = source.get("tactics")
    raw_techniques = source.get("techniques")
    if raw_tactics is None:
        raw_tactics = []
    if raw_techniques is None:
        raw_techniques = []
    if not isinstance(raw_tactics, list) or not isinstance(raw_techniques, list):
        raise PayloadError("validation_error", "unsupported tactics or techniques metadata")
    if any(not isinstance(tactic, str) or tactic not in TACTICS for tactic in raw_tactics):
        raise PayloadError("validation_error", "unsupported tactic metadata")
    if any(not isinstance(technique, str) or not TECHNIQUE.fullmatch(technique) for technique in raw_techniques):
        raise PayloadError("validation_error", "unsupported technique metadata")
    if raw_techniques and len(raw_tactics) != 1:
        raise PayloadError("validation_error", "techniques need one unambiguous source tactic")
    if len(set(raw_tactics)) != len(raw_tactics) or len(set(raw_techniques)) != len(raw_techniques):
        raise PayloadError("validation_error", "duplicate tactic or technique metadata")
    if not raw_tactics:
        return None
    mapped: list[dict[str, Any]] = [{"tactic": tactic} for tactic in raw_tactics]
    if raw_techniques:
        mapped[0]["techniques"] = [{"technique": technique} for technique in raw_techniques]
    return mapped


def build_detection_payload(
    row: dict, query: str, *, enable: bool, allow_approximate: bool,
    frequency: str | None, accept_unvalidated: bool, accept_lookback: bool,
    tenant_id: str,
) -> dict:
    """Build one create body from already verified local bytes; never perform I/O."""
    if not isinstance(query, str) or not _without_translator_header(query).strip():
        raise PayloadError("skipped_no_query", "rule has no detection query")
    if row.get("translation_verdict") == "UNSUPPORTED":
        raise PayloadError("unsupported_translation", "translator marked query unsupported")
    if row.get("translation_verdict") not in {"EXACT", "APPROXIMATE"}:
        raise PayloadError("validation_error", "missing or unknown translation verdict")
    if row.get("kind") != "Scheduled":
        raise PayloadError("unsupported_schedule", "only Scheduled rules can be mapped")

    source = row.get("source")
    if not isinstance(source, dict):
        raise PayloadError("validation_error", "missing source metadata")
    chosen_frequency = frequency if frequency is not None else source.get("queryFrequency")
    if chosen_frequency not in FREQUENCIES:
        raise PayloadError("unsupported_schedule", "frequency must be PT1H, PT3H, PT12H, or P1D")
    if source.get("queryPeriod") is not None and not accept_lookback:
        raise PayloadError("validation_error", "lookback_not_mapped: acknowledge source queryPeriod")

    severity = source.get("severity")
    if not isinstance(severity, str) or severity.lower() not in SEVERITIES:
        raise PayloadError("validation_error", "missing or unsupported severity")
    digest = hashlib.sha256(query.encode("utf-8")).hexdigest()
    if row.get("query_sha256") != digest:
        raise PayloadError("validation_error", "query digest does not match manifest")

    evidence = row.get("target_validation")
    validated = (isinstance(evidence, dict) and evidence.get("state") == "validated"
                 and evidence.get("tenant_id") == tenant_id and bool(tenant_id)
                 and evidence.get("query_sha256") == digest)
    if enable:
        if row["translation_verdict"] == "APPROXIMATE" and not allow_approximate:
            raise PayloadError("unsupported_translation", "approximate enable needs allow_approximate")
        if not validated:
            raise PayloadError("unvalidated_query", "enable needs validated query for this tenant and digest")
    elif not validated and not accept_unvalidated:
        raise PayloadError("unvalidated_query", "disabled unvalidated query needs acknowledgement")

    identifier = row.get("source_rule_id")
    name = row.get("display_name")
    if not isinstance(identifier, str) or not identifier or not isinstance(name, str) or not name.strip():
        raise PayloadError("validation_error", "missing source rule ID or display name")
    alert: dict[str, Any] = {"title": name, "severity": severity.lower()}
    description = _text_metadata(source, "description")
    recommended = _text_metadata(source, "recommendedActions")
    if description is not None:
        alert["description"] = description
    if recommended is not None:
        alert["recommendedActions"] = recommended
    tactics = _tactics(source)
    if tactics is not None:
        alert["tactics"] = tactics
    body: dict[str, Any] = {
        "id": identifier, "displayName": name, "status": "enabled" if enable else "disabled",
        "queryCondition": {"queryText": _without_translator_header(query)},
        "schedule": {"frequency": chosen_frequency},
        "detectionAction": {"alertTemplate": alert},
    }
    if description is not None:
        body["description"] = description
    return body


def compare_existing(expected: dict, actual: dict) -> bool:
    """Compare mapped fields, tolerating server-owned fields on a read-back."""
    if not isinstance(expected, dict) or not isinstance(actual, dict):
        return False
    if not expected.get("id") or not actual.get("id"):
        return False
    if str(expected.get("id", "")).casefold() != str(actual.get("id", "")).casefold():
        return False

    def subset(want: Any, got: Any) -> bool:
        if isinstance(want, dict):
            return isinstance(got, dict) and all(
                key in got and subset(value, got[key]) for key, value in want.items())
        if isinstance(want, list):
            return isinstance(got, list) and len(want) == len(got) and all(
                subset(value, item) for value, item in zip(want, got))
        return want == got

    if not subset({key: value for key, value in expected.items() if key != "id"}, actual):
        return False

    def optional(value: Any) -> Any:
        return None if value is None or value == "" or value == [] or value == {} else value

    def without_odata(value: Any) -> Any:
        if isinstance(value, dict):
            return {key: without_odata(item) for key, item in value.items()
                    if not key.startswith("@odata.")}
        if isinstance(value, list):
            return [without_odata(item) for item in value]
        return value

    def tactics(value: Any) -> Any:
        if not isinstance(value, list):
            return value
        return [{key: without_odata(item) for key, item in tactic.items()
                 if key in {"tactic", "techniques"} and optional(item) is not None}
                if isinstance(tactic, dict) else tactic for tactic in value]

    def alert_metadata(rule: dict) -> dict:
        action = rule.get("detectionAction")
        alert = action.get("alertTemplate") if isinstance(action, dict) else None
        if not isinstance(alert, dict):
            return {}
        keys = {"title", "severity", "description", "recommendedActions", "tactics",
                "entityMappings", "customDetails", "category", "mitreTechniques", "impactedAssets"}
        return {key: tactics(value) if key == "tactics" else without_odata(value)
                for key, value in alert.items() if key in keys and optional(value) is not None}

    if optional(expected.get("description")) != optional(actual.get("description")):
        return False
    if alert_metadata(expected) != alert_metadata(actual):
        return False
    for field in ("automatedActions", "organizationalScope", "responseActions"):
        expected_action = expected.get("detectionAction") or {}
        actual_action = actual.get("detectionAction") or {}
        if optional(without_odata(expected_action.get(field))) != optional(
            without_odata(actual_action.get(field))
        ):
            return False
    return True
