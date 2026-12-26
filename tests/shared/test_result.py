"""Tests for shared/result.py — ResultRow Pydantic model configuration."""
from __future__ import annotations

import pytest
from pydantic import ValidationError

from shared.result import ResultRow


def test_extra_field_raises_validation_error():
    """Typo'd field name must raise ValidationError, not silently produce blank detail."""
    with pytest.raises(ValidationError):
        ResultRow(status="ok", detial="some detail")  # typo: 'detial' not 'detail'


def test_valid_construction_succeeds():
    """Ensure normal construction still works after adding extra='forbid'."""
    row = ResultRow(status="ok", detail="all good")
    assert row.status == "ok"
    assert row.detail == "all good"


def test_valid_error_construction():
    """ResultRow.error() factory method still works."""
    row = ResultRow.error(detail="something broke")
    assert row.status == "error"
    assert row.detail == "something broke"
