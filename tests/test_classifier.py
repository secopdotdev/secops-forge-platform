"""Unit tests for ErrorClassifier."""
from __future__ import annotations

import pytest

from utilities.azure_pim_troubleshooter import ErrorClass, classify_response, classify_exception


class TestClassifyResponse:
    def test_429_is_rate_limited(self, fake_response_factory):
        r = fake_response_factory(status_code=429)
        assert classify_response(r) == ErrorClass.RATE_LIMITED

    def test_401_invalid_token(self, fake_response_factory):
        r = fake_response_factory(status_code=401, text='{"error":{"code":"InvalidAuthenticationToken"}}')
        assert classify_response(r) == ErrorClass.TOKEN_EXPIRED

    def test_403_insufficient_privs(self, fake_response_factory):
        r = fake_response_factory(status_code=403, text='{"error":{"code":"InsufficientPrivileges"}}')
        assert classify_response(r) == ErrorClass.SCOPE_MISSING

    def test_403_authorization_failed(self, fake_response_factory):
        r = fake_response_factory(status_code=403, text='Status:403; Error:AuthorizationFailed')
        assert classify_response(r) == ErrorClass.SCOPE_MISSING

    def test_403_insufficient_privileges_spaced_graph_prose(self, fake_response_factory):
        # fix-081: the actual Microsoft Graph 403 body text (with the space) --
        # previously fell through to UNCLASSIFIED.
        r = fake_response_factory(
            status_code=403,
            text="Insufficient privileges to complete the operation.",
        )
        assert classify_response(r) == ErrorClass.SCOPE_MISSING

    def test_403_authorization_request_denied(self, fake_response_factory):
        r = fake_response_factory(
            status_code=403,
            text='{"error":{"code":"Authorization_RequestDenied"}}',
        )
        assert classify_response(r) == ErrorClass.SCOPE_MISSING

    def test_400_tenant_not_found(self, fake_response_factory):
        r = fake_response_factory(status_code=400, text="Tenant 'abc-123' not found in directory")
        assert classify_response(r) == ErrorClass.TENANT_MISROUTED

    def test_400_aadsts90002(self, fake_response_factory):
        r = fake_response_factory(
            status_code=400,
            text="AADSTS90002: Tenant 'abc' not found. Check to make sure you have the correct tenant ID.",
        )
        assert classify_response(r) == ErrorClass.TENANT_MISROUTED

    def test_text_none_does_not_crash(self, fake_response_factory):
        r = fake_response_factory(status_code=503, text=None)
        assert classify_response(r) == ErrorClass.UPSTREAM_DOWN

    def test_503(self, fake_response_factory):
        assert classify_response(fake_response_factory(status_code=503)) == ErrorClass.UPSTREAM_DOWN

    def test_502(self, fake_response_factory):
        assert classify_response(fake_response_factory(status_code=502)) == ErrorClass.UPSTREAM_DOWN

    def test_504(self, fake_response_factory):
        assert classify_response(fake_response_factory(status_code=504)) == ErrorClass.UPSTREAM_DOWN

    def test_200_is_unclassified(self, fake_response_factory):
        assert classify_response(fake_response_factory(status_code=200)) is None

    def test_404_is_unclassified(self, fake_response_factory):
        # 404 is out of scope for MVP
        assert classify_response(fake_response_factory(status_code=404)) == ErrorClass.UNCLASSIFIED


class TestClassifyException:
    def test_ssl_error_is_network_broken(self):
        import requests
        exc = requests.exceptions.SSLError("certificate verify failed")
        assert classify_exception(exc) == ErrorClass.NETWORK_BROKEN

    def test_proxy_error_is_network_broken(self):
        import requests
        exc = requests.exceptions.ConnectionError("Cannot connect to proxy")
        assert classify_exception(exc) == ErrorClass.NETWORK_BROKEN

    def test_dns_error_is_network_broken(self):
        import requests
        exc = requests.exceptions.ConnectionError("getaddrinfo failed")
        assert classify_exception(exc) == ErrorClass.NETWORK_BROKEN

    def test_unknown_exception_is_unclassified(self):
        assert classify_exception(ValueError("not a connection error")) == ErrorClass.UNCLASSIFIED


class TestClassifyExceptionTimeouts:
    """fix-081/gap-069: connect/read timeouts previously fell through to UNCLASSIFIED."""

    def test_connect_timeout_is_network_broken(self):
        import httpx
        assert classify_exception(httpx.ConnectTimeout("connect timed out")) == ErrorClass.NETWORK_BROKEN

    def test_read_timeout_is_network_broken(self):
        import httpx
        assert classify_exception(httpx.ReadTimeout("read timed out")) == ErrorClass.NETWORK_BROKEN

    def test_bare_timeout_error_is_network_broken(self):
        assert classify_exception(TimeoutError("timed out")) == ErrorClass.NETWORK_BROKEN
