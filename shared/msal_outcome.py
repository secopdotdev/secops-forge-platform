"""The ONE classifier for an MSAL silent-acquisition result (sender, health probes, Activity Log).

Pure: no msal, httpx or shared.platform import. Only kind + AADSTS number survive; the error text
(trace ids, tenant GUIDs, UPNs) is discarded. interaction_required is a sign-in need (MFA / Conditional
Access), never a consent gap; only AADSTS65001 means "not consented".
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Mapping, Optional

KINDS = ("ok", "not-consented", "sign-in-expired", "needs-interactive", "not-tested", "unclassified")
# Copy of shared.platform.aadsts.AADSTS_CODE.pattern (this module may not import shared.platform); a test pins equality.
# ASCII digits only; (?!\d) rejects a longer run, including Unicode digits, so AADSTS16500123 yields no code.
AADSTS_PATTERN = r"AADSTS([0-9]{4,7})(?!\d)"
_AADSTS = re.compile(AADSTS_PATTERN)
# Entra reference-error-codes rows (Microsoft Learn, fetched 2026-10-22): 50074
# UserStrongAuthClientAuthNRequiredInterrupt, 50076 UserStrongAuthClientAuthNRequired, 50079
# UserStrongAuthEnrollmentRequired (MFA); 53000 DeviceNotCompliant, 53001 DeviceNotDomainJoined,
# 53003 BlockedByConditionalAccess (Conditional Access). Set membership CONFIRMED to exist as MFA/CA codes.
# Caveat per that source: 53000/53001 need device action and 53003 blocks issuance, so an interactive retry
# alone will not fix those three; "condition not satisfiable silently" is what this set means.
NEEDS_INTERACTIVE_CODES = frozenset({50074, 50076, 50079, 53000, 53001, 53003})
_NOT_CONSENTED, _SIGN_IN_EXPIRED = 65001, 70043


@dataclass(frozen=True)
class SilentOutcome:
    kind: str                # one of KINDS
    code: Optional[int]      # the AADSTS number when the error text carried one; the text itself is discarded


def classify_silent_result(result: Optional[Mapping]) -> SilentOutcome:
    """Classify an MSAL silent result. None is `not-tested`; a non-mapping is `unclassified`; odd values never raise
    (a Mapping subclass whose .get raises is the caller's bug and propagates)."""
    if result is None:
        return SilentOutcome("not-tested", None)
    if not isinstance(result, Mapping):
        return SilentOutcome("unclassified", None)
    token = result.get("access_token")
    if isinstance(token, str) and token:
        return SilentOutcome("ok", None)
    desc = result.get("error_description")
    match = _AADSTS.search(desc) if isinstance(desc, str) else None
    code = int(match.group(1)) if match else None
    if code == _NOT_CONSENTED:
        return SilentOutcome("not-consented", code)
    if code == _SIGN_IN_EXPIRED:
        return SilentOutcome("sign-in-expired", code)
    if result.get("error") == "interaction_required" or code in NEEDS_INTERACTIVE_CODES:
        return SilentOutcome("needs-interactive", code)
    return SilentOutcome("unclassified", code)
