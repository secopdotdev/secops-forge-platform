"""V2: the invalid-expiry and not-observed labels are one line `what failed: cause. Fix: action`."""
from __future__ import annotations

from datetime import date

from shared import credential_expiry as ce
from shared import health_view as hv

KEY = "MAIL_RO_EXPIRES"


def test_invalid_expiry_label_names_key_format_and_fix_but_not_the_value():
    value = "03-04-2027"
    (row,) = [e for e in ce.expiry_statuses({KEY: value}, date(2026, 10, 28)) if e.key == KEY]
    assert row.state == "invalid"          # the strict validator is unchanged
    label = hv._expiry_label(row, True)
    assert label == (f"{KEY} expiry is not a valid YYYY-MM-DD date. "
                     "Fix: set it as YYYY-MM-DD in the credential bundle and re-import")
    assert value not in label and "\n" not in label


def test_not_observed_is_not_worded_as_a_sign_in_state():
    label = hv.CLAIMS_LABELS["not-observed"]
    assert "signed in" not in label.lower()
    assert "not exercised yet" in label and "Fix: run Test or Run all" in label
