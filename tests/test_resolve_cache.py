"""Tests for api/resolve_cache.py -- session-scoped ID-resolution cache (FORGE-03).

Hermetic: pure in-memory logic, no network/subprocess. Uses ResolveCache's own ttl_s
constructor arg (never the module-level singleton) so tests never interfere with each
other or with real request handling.
"""
from __future__ import annotations

from unittest import mock

from api.resolve_cache import ResolveCache


def test_set_then_get_returns_value():
    cache = ResolveCache(ttl_s=60)
    cache.set("falcon", "hostname_to_device_id", "MACHINE01", "abc123")
    assert cache.get("falcon", "hostname_to_device_id", "MACHINE01") == "abc123"


def test_get_miss_returns_none():
    cache = ResolveCache(ttl_s=60)
    assert cache.get("falcon", "hostname_to_device_id", "UNKNOWN") is None


def test_set_empty_resolved_id_is_never_cached():
    """A miss/empty resolution must never be cached -- it would mask a later real resolve."""
    cache = ResolveCache(ttl_s=60)
    cache.set("entra", "upn_to_user_id", "nobody@corp.com", "")
    assert cache.get("entra", "upn_to_user_id", "nobody@corp.com") is None
    assert len(cache) == 0


def test_key_normalization_is_case_insensitive():
    cache = ResolveCache(ttl_s=60)
    cache.set("Falcon", "Hostname_To_Device_Id", "Machine01", "abc123")
    assert cache.get("falcon", "hostname_to_device_id", "MACHINE01") == "abc123"
    assert cache.get("FALCON", "HOSTNAME_TO_DEVICE_ID", "machine01") == "abc123"


def test_entry_expires_after_ttl():
    cache = ResolveCache(ttl_s=10)
    with mock.patch("api.resolve_cache.time.monotonic", return_value=1000.0):
        cache.set("falcon", "hostname_to_device_id", "MACHINE01", "abc123")
    with mock.patch("api.resolve_cache.time.monotonic", return_value=1000.0 + 5):
        assert cache.get("falcon", "hostname_to_device_id", "MACHINE01") == "abc123"
    with mock.patch("api.resolve_cache.time.monotonic", return_value=1000.0 + 11):
        assert cache.get("falcon", "hostname_to_device_id", "MACHINE01") is None


def test_different_lookup_types_do_not_collide():
    cache = ResolveCache(ttl_s=60)
    cache.set("falcon", "hostname_to_device_id", "shared-value", "device-id-1")
    cache.set("entra", "upn_to_user_id", "shared-value", "user-id-2")
    assert cache.get("falcon", "hostname_to_device_id", "shared-value") == "device-id-1"
    assert cache.get("entra", "upn_to_user_id", "shared-value") == "user-id-2"


def test_clear_empties_the_store():
    cache = ResolveCache(ttl_s=60)
    cache.set("falcon", "hostname_to_device_id", "MACHINE01", "abc123")
    cache.clear()
    assert len(cache) == 0
    assert cache.get("falcon", "hostname_to_device_id", "MACHINE01") is None
