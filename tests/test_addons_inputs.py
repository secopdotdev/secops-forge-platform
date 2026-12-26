import pytest

from shared.addons.inputs import AddonInputError, parse_targets
from shared.addons.spec import InputSpec

CSV = InputSpec(kind="csv", label="t", id_columns=("device_id", "hostname"))
FROZEN = InputSpec(kind="frozen_csv", label="t", id_columns=("tenant_id", "incident_id"))
TOKENS = InputSpec(kind="tokens", label="t")


def test_csv_first_present_id_column_wins_and_rows_are_kept():
    ts = parse_targets(CSV, "device_id,hostname,sha1\n,host-a,abc\nd1,host-b,\n")
    assert [t.target_id for t in ts] == ["host-a", "d1"]
    assert ts[0].row["sha1"] == "abc"


def test_csv_duplicates_collapse_preserving_order():
    ts = parse_targets(CSV, "hostname\nb\na\nb\n")
    assert [t.target_id for t in ts] == ["b", "a"]


@pytest.mark.parametrize("text", [None, "", "   \n", "device_id,hostname\n"])
def test_empty_or_header_only_refused(text):
    with pytest.raises(AddonInputError):
        parse_targets(CSV, text)


def test_csv_without_any_id_column_header_refused():
    with pytest.raises(AddonInputError, match="device_id"):
        parse_targets(CSV, "name\nx\n")


def test_csv_row_with_no_id_refused_not_indexed():  # OD-2
    with pytest.raises(AddonInputError, match="row 2"):
        parse_targets(CSV, "device_id,hostname\nd1,\n,\n")


def test_frozen_csv_composite_and_strictness():
    ts = parse_targets(FROZEN, "tenant_id,incident_id\nt1,5\nt2,5\n")
    assert [t.target_id for t in ts] == ["t1:5", "t2:5"]
    with pytest.raises(AddonInputError):
        parse_targets(FROZEN, "tenant_id,incident_id\nt1,\n")
    with pytest.raises(AddonInputError, match="incident_id"):
        parse_targets(FROZEN, "tenant_id\nt1\n")


def test_tokens():
    ts = parse_targets(TOKENS, "host-a, host-b\nhost-a")
    assert [t.target_id for t in ts] == ["host-a", "host-b"]
    assert ts[0].row == {"token": "host-a"}
