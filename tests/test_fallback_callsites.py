"""Structural tests: verify all read scripts use resolve_app_credentials with the correct chains.

These are static source-inspection tests — they verify that the call sites have been
migrated from standalone getenv_required pairs to the resolve_app_credentials helper, and
that the independent-resolution bug in risky-user-check.py has been removed.

LIMITATION: these match chain strings via text search; they do NOT execute the
scripts, so they cannot catch a wrong LHS variable binding or a misrouted
downstream call. Behavioral coverage of each script's main() credential path is
tracked separately (the per-script stubs in test_<script>.py remain TODO).
"""
from pathlib import Path
import pytest

ROOT = Path(__file__).resolve().parent.parent
EXPECT = {
    # risky-user-check.py migrated to the shared run(ctx)+execute() framework —
    # Graph and Sentinel credential resolution both now happen inside AddonContext.from_env,
    # driven by the "sentinel" platform's registry entry, not a direct script-level
    # resolve_app_credentials call. Coverage of that chain moved to
    # test_sentinel_platform_uses_correct_fallback_chain below (behavioral, not text-pin).
    #
    # shift-handoff-brief.py now delegates Defender creds to DefenderClient.from_env() which
    # calls resolve_app_credentials(["DEFENDER_RO","DEFENDER_RW"]) internally.
    # No direct script-level call needed — invariant is enforced at the platform-client layer.
    # "investigations/shift-handoff-brief.py": ['["DEFENDER_RO", "DEFENDER_RW"]'],
    # defender-poll-to-csv.py delegates to DefenderClient.from_env() which calls
    # resolve_app_credentials(["DEFENDER_RO","DEFENDER_RW"]) internally.
    # No direct script-level call needed — invariant is enforced at the platform-client layer.
    # "kpi-reporting/defender-poll-to-csv.py": ['["DEFENDER_RO", "DEFENDER_RW"]'],
    # azure-sentinel-query.py and sentinel-alert-export.py migrated to SentinelClient.from_env()
    # which calls resolve_app_credentials internally; credential chain validation moved to
    # SentinelClient tests (tests/test_platform_sentinel.py).
}

@pytest.mark.parametrize("rel,chains", EXPECT.items())
def test_callsite_uses_resolve_chain(rel, chains):
    src = (ROOT / rel).read_text(encoding="utf-8")
    assert "resolve_app_credentials" in src, f"{rel} missing helper"
    for chain in chains:
        assert chain in src, f"{rel} missing chain {chain}"

def test_risky_user_no_independent_sentinel_resolution():
    src = (ROOT / "investigations/risky-user-check.py").read_text(encoding="utf-8")
    assert 'os.getenv("SENTINEL_RO_CLIENT_ID") or' not in src
    assert 'os.getenv("SENTINEL_RO_CLIENT_SECRET") or' not in src


def test_sentinel_platform_uses_correct_fallback_chain():
    """Behavioral replacement for the retired text-pin on
    risky-user-check.py's own resolve_app_credentials call: that call site no longer
    exists post-migration (the script resolves Sentinel creds via ctx.sentinel, built by
    AddonContext.from_env from the "sentinel" platform's registry entry) — so this asserts
    the registry's client_chain directly instead of grepping script source."""
    from shared.platform import registry

    assert registry.get("sentinel").client_chain == ("SENTINEL_RO", "DEFENDER_RO", "DEFENDER_RW")
