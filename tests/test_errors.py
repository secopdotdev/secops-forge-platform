"""Tests for the shared.errors additions: MissingCredentialsError and httpx re-exports."""
from __future__ import annotations

import httpx
import pytest

import shared.errors as errors


def test_missing_credentials_error_attributes():
    exc = errors.MissingCredentialsError("m", platform="p", write=True)
    assert exc.platform == "p"
    assert exc.write is True
    assert str(exc) == "m"


def test_missing_credentials_error_defaults():
    exc = errors.MissingCredentialsError("m")
    assert exc.platform is None
    assert exc.write is False
    assert str(exc) == "m"
    assert isinstance(exc, RuntimeError)


def test_context_reexports_the_same_class():
    from shared.addons.context import MissingCredentialsError

    assert MissingCredentialsError is errors.MissingCredentialsError


@pytest.mark.parametrize(
    "name", ["HTTPStatusError", "RequestError", "TransportError", "Response", "AsyncClient", "Client", "Timeout"]
)
def test_httpx_reexport_is_the_httpx_object(name):
    assert getattr(errors, name) is getattr(httpx, name)


def test_pagination_error_reexport():
    from shared.pagination import PaginationError

    assert errors.PaginationError is PaginationError
