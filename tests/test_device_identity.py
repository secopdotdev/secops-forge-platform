"""Tests for shared/device_identity.py -- the D-09 free-form target-list tokenizer
and the D-10 cross-platform resolution facade (``resolve_targets``).

Hermetic, no network, no credentials -- the tokenizer is pure string parsing;
the facade tests inject fake ``shared.resolve.Provider`` callables (same fake-
provider convention as ``tests/test_resolve.py``), never a real network call.
"""
from __future__ import annotations

from shared.device_identity import IdentityCandidate, TargetResolution, parse_target_tokens, resolve_targets
from shared.resolve import ResolvedIdentity, SourceOutcome, bind_provider


def test_parse_target_tokens_mixed_delimiters_quotes_and_header():
    raw = 'hostname\nWKSTN-1, WKSTN-2;WKSTN-3\n"WKSTN-4"'
    assert parse_target_tokens(raw) == ("WKSTN-1", "WKSTN-2", "WKSTN-3", "WKSTN-4")


def test_parse_target_tokens_non_header_first_line_is_kept_as_data():
    assert parse_target_tokens("WKSTN-1\nWKSTN-2")[0] == "WKSTN-1"
    assert parse_target_tokens("WKSTN-1\nWKSTN-2") == ("WKSTN-1", "WKSTN-2")


def test_parse_target_tokens_dedupes_preserving_first_seen_order():
    assert parse_target_tokens("a,b,a,c,b") == ("a", "b", "c")


def test_parse_target_tokens_drops_empty_tokens():
    assert parse_target_tokens("a,,b,,, c") == ("a", "b", "c")


def test_parse_target_tokens_splits_on_tabs_and_runs_of_spaces():
    assert parse_target_tokens("a\tb   c") == ("a", "b", "c")


def test_parse_target_tokens_strips_single_and_double_quotes():
    assert parse_target_tokens("'a', \"b\", c") == ("a", "b", "c")


def test_parse_target_tokens_header_detection_is_case_insensitive():
    assert parse_target_tokens("Device_ID\nabc123") == ("abc123",)


def test_parse_target_tokens_header_row_with_multiple_known_labels_all_dropped():
    # Every token on the first line is a known label -> the whole line is the header.
    assert parse_target_tokens("hostname,device_id\nWKSTN-1,ABC123") == ("WKSTN-1", "ABC123")


def test_parse_target_tokens_first_line_with_one_unknown_token_is_data():
    # "hostname" is a label but "extra-thing" is not -> the WHOLE line is data, not a header.
    result = parse_target_tokens("hostname,extra-thing\nWKSTN-2")
    assert "hostname" in result
    assert "extra-thing" in result
    assert "WKSTN-2" in result


def test_parse_target_tokens_empty_input_returns_empty_tuple():
    assert parse_target_tokens("") == ()
    assert parse_target_tokens("   \n  \n") == ()


def test_parse_target_tokens_defender_id_and_hostname_mix():
    raw = "a" * 40 + "\nWKSTN-1"
    assert parse_target_tokens(raw) == ("a" * 40, "WKSTN-1")


# ---------------------------------------------------------------------------
# resolve_targets -- the D-10 cross-platform resolution facade
# ---------------------------------------------------------------------------

_HOST = "wkstn-1.corp.local"  # dotted, non-hex -> classify()'d as "fqdn" -> fans out to both platforms


def _matching_provider(source_name: str, *, tenant_id: str, native_id: str, last_seen: str | None):
    async def _p(identifier, cls):
        ident = ResolvedIdentity(
            platform="defender", tenant_id=tenant_id, tenant_name=tenant_id,
            native_id=native_id, label=identifier, last_seen=last_seen,
        )
        return SourceOutcome(source=source_name, status="matched", matches=[ident])

    return bind_provider(_p, source_name)


def _error_provider(source_name: str):
    async def _p(identifier, cls):
        return SourceOutcome(source=source_name, status="error", error="boom")

    return bind_provider(_p, source_name)


def _no_match_provider(source_name: str):
    async def _p(identifier, cls):
        return SourceOutcome(source=source_name, status="no_match")

    return bind_provider(_p, source_name)


async def test_resolve_targets_fan_out_mode_yields_every_match():
    providers = [
        _matching_provider("defender/tenantA", tenant_id="t-a", native_id="dev-a", last_seen="2026-01-01T00:00:00Z"),
        _matching_provider("defender/tenantB", tenant_id="t-b", native_id="dev-b", last_seen="2026-02-01T00:00:00Z"),
    ]
    results = await resolve_targets([_HOST], providers=providers, mode="fan-out")
    assert len(results) == 1
    r = results[0]
    assert isinstance(r, TargetResolution)
    assert len(r.chosen) == 2
    assert r.rejected == ()


async def test_resolve_targets_most_recent_mode_picks_greatest_last_seen():
    providers = [
        _matching_provider("defender/tenantA", tenant_id="t-a", native_id="dev-a", last_seen="2026-01-01T00:00:00Z"),
        _matching_provider("defender/tenantB", tenant_id="t-b", native_id="dev-b", last_seen="2026-02-01T00:00:00Z"),
    ]
    results = await resolve_targets([_HOST], providers=providers, mode="most-recent")
    r = results[0]
    assert len(r.chosen) == 1
    assert isinstance(r.chosen[0], IdentityCandidate)
    assert r.chosen[0].last_seen == "2026-02-01T00:00:00Z"
    assert len(r.rejected) == 1


async def test_resolve_targets_missing_last_seen_never_beats_a_real_one():
    providers = [
        _matching_provider("defender/tenantA", tenant_id="t-a", native_id="dev-a", last_seen=None),
        _matching_provider("defender/tenantB", tenant_id="t-b", native_id="dev-b", last_seen="2020-01-01T00:00:00Z"),
    ]
    results = await resolve_targets([_HOST], providers=providers, mode="most-recent")
    r = results[0]
    assert len(r.chosen) == 1
    assert r.chosen[0].tenant_id == "t-b"


async def test_resolve_targets_last_seen_tie_breaks_ascending_tenant_and_native_id_order_independent():
    same_ts = "2026-01-01T00:00:00Z"
    providers = [
        _matching_provider("defender/tenantB", tenant_id="t-b", native_id="dev-b", last_seen=same_ts),
        _matching_provider("defender/tenantA", tenant_id="t-a", native_id="dev-a", last_seen=same_ts),
    ]
    results = await resolve_targets([_HOST], providers=providers, mode="most-recent")
    assert results[0].chosen[0].tenant_id == "t-a"

    reversed_results = await resolve_targets([_HOST], providers=list(reversed(providers)), mode="most-recent")
    assert reversed_results[0].chosen[0].tenant_id == "t-a"


async def test_resolve_targets_provider_error_lands_in_degraded_sources_not_no_match():
    providers = [
        _error_provider("defender/tenantA"),
        _matching_provider("defender/tenantB", tenant_id="t-b", native_id="dev-b", last_seen="2026-01-01T00:00:00Z"),
    ]
    results = await resolve_targets([_HOST], providers=providers, mode="fan-out")
    r = results[0]
    assert len(r.chosen) == 1
    assert "defender/tenantA" in r.degraded_sources


async def test_resolve_targets_zero_matches_yields_errors_not_exception():
    providers = [_no_match_provider("defender/tenantA")]
    results = await resolve_targets([_HOST], providers=providers, mode="fan-out")
    r = results[0]
    assert r.chosen == ()
    assert len(r.errors) >= 1
