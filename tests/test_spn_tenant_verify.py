"""utilities/spn-tenant-verify.py: prints ids, states, AADSTS codes and skip reasons only."""
from __future__ import annotations

import builtins
import importlib.util
import os
import random
import string
import subprocess
import sys
from pathlib import Path

import pytest

from shared.platform import spn_discovery as sd

ROOT = Path(__file__).resolve().parent.parent
_SPEC = importlib.util.spec_from_file_location("spn_tenant_verify", ROOT / "utilities" / "spn-tenant-verify.py")
mod = importlib.util.module_from_spec(_SPEC)
sys.modules["spn_tenant_verify"] = mod
_SPEC.loader.exec_module(mod)

C1, ARM = "11111111-aaaa-4aaa-8aaa-000000000001", "33333333-cccc-4ccc-8ccc-000000000003"
T1, T2 = "22222222-bbbb-4bbb-8bbb-000000000001", "22222222-bbbb-4bbb-8bbb-000000000002"
SECRET = "canary-secret-value-not-real"


@pytest.fixture()
def env(monkeypatch):
    async def _noop():
        return None
    monkeypatch.setattr(mod, "ensure_secrets_loaded", _noop)
    monkeypatch.setattr(mod, "load_config", lambda *a, **k: object())
    ambient = [f"{p}_CLIENT_{part}" for p in (*sd._PREFIX_TIER, *sd._FALCON_TIER, sd.PACKAGER_PREFIX)
               for part in ("ID", "SECRET")] + ["AZURE_CLIENT_ID", "DEFENDER_PUBLIC_CLIENT_ID"]
    for k in ambient:                       # the CLI reads os.environ: start from no credentials at all
        monkeypatch.delenv(k, raising=False)
    for k, v in {"AZURE_TENANT_IDS": f"{T1},{T2}", "DEFENDER_RO_CLIENT_ID": C1,
                 "DEFENDER_RO_CLIENT_SECRET": SECRET, "AZURE_TENANT_ID": "", "DEFENDER_TENANT_ID": ""}.items():
        monkeypatch.setenv(k, v)


def _fake(calls, outcomes, notes_to_add=()):
    async def fake_discover(clients, tenants, attempt, *, path=None, now=None, unlock=None, notes=None, labels=None):
        calls.append({"clients": list(clients), "tenants": list(tenants), "unlock": unlock})
        notes.extend(notes_to_add)
        return outcomes
    return fake_discover


async def test_discover_prints_ids_states_codes_and_skip_reasons_only(env, monkeypatch, capsys):
    calls = []
    monkeypatch.setenv("AZURE_CLIENT_ID", "public-guid")
    monkeypatch.setenv("FALCON_RO_CLIENT_ID", "fid")
    monkeypatch.setenv("FALCON_RO_CLIENT_SECRET", "fsecret")
    monkeypatch.setattr(sd, "discover", _fake(calls, {(C1, T1): sd.PairOutcome(C1, T1, "ok", None, "t"),
                                                       (C1, T2): sd.PairOutcome(C1, T2, "absent", 700016, "t")}))
    assert await mod.main(["--discover"]) == 0
    out = capsys.readouterr()
    assert calls == [{"clients": [C1], "tenants": [T1, T2], "unlock": False}]     # the CLI is session-start mode
    assert f"{C1}\t{T2}\tabsent\t700016" in out.out and f"{C1}\t{T1}\tok\t-" in out.out
    assert "skipped AZURE_CLIENT_ID: public client, no secret (interactive sign-in only)" in out.out
    assert "skipped FALCON_RO: not an Entra app" in out.out and "skipped DEFENDER_RW: tier locked" in out.out
    assert SECRET not in out.out + out.err and "fsecret" not in out.out + out.err and "public-guid" not in out.out


async def test_discover_also_attempts_the_packager_arm_pair_when_it_has_a_secret(env, monkeypatch):
    calls = []
    monkeypatch.setenv("ARM_CLIENT_ID", ARM.upper())
    monkeypatch.setenv("ARM_CLIENT_SECRET", "arm-secret")
    monkeypatch.setattr(sd, "discover", _fake(calls, {}))
    await mod.main(["--discover"])
    assert sorted(calls[0]["clients"]) == sorted([C1, ARM])


async def test_arm_client_id_without_a_secret_is_a_visible_public_client_skip(env, monkeypatch, capsys):
    monkeypatch.setenv("ARM_CLIENT_ID", ARM)
    monkeypatch.setattr(sd, "discover", _fake([], {}))
    await mod.main(["--discover"])
    assert "skipped ARM_CLIENT_ID: public client, no secret (interactive sign-in only)" in capsys.readouterr().out


async def test_default_mode_reads_the_stored_map_and_never_attempts(env, monkeypatch, capsys):
    monkeypatch.setattr(sd, "discover", lambda *a, **k: pytest.fail("default mode must not sign in"))
    sd.save_map(sd.state_path(), sd.DiscoveryMap((C1,), (T1, T2), {
        (C1, T1): sd.PairOutcome(C1, T1, "ok", None, "t"), (C1, T2): sd.PairOutcome(C1, T2, "absent", 700011, "t")}))
    assert await mod.main([]) == 0
    assert f"{C1}\t{T2}\tabsent\t700011" in capsys.readouterr().out


async def test_unattempted_pair_exits_one(env, capsys):
    assert await mod.main([]) == 1
    assert "unattempted" in capsys.readouterr().out


async def test_an_error_pair_exits_one_and_notes_are_printed(env, monkeypatch, capsys):
    monkeypatch.setattr(sd, "discover", _fake([], {(C1, T1): sd.PairOutcome(C1, T1, "error", 7000215, "t"),
                                                    (C1, T2): sd.PairOutcome(C1, T2, "ok", None, "t")},
                                              ["circuit breaker stopped the run after HTTP 429; 3 pair(s) left"]))
    assert await mod.main(["--discover"]) == 1
    out = capsys.readouterr().out
    assert f"{C1}\t{T1}\terror\t7000215" in out and "note: circuit breaker stopped the run after HTTP 429" in out


async def test_no_tenants_exits_two_with_one_line_and_still_prints_skips(env, monkeypatch, capsys):
    monkeypatch.setenv("AZURE_TENANT_IDS", "")
    monkeypatch.setenv("AZURE_CLIENT_ID", "public-guid")
    assert await mod.main([]) == 2
    out = capsys.readouterr()
    assert out.err.count("\n") == 1 and "Fix:" in out.err and "skipped AZURE_CLIENT_ID: public client" in out.out


async def test_no_credentials_exits_two(env, monkeypatch, capsys):
    monkeypatch.setenv("DEFENDER_RO_CLIENT_SECRET", "")
    monkeypatch.setenv("FALCON_RO_CLIENT_ID", "fid")
    monkeypatch.setenv("FALCON_RO_CLIENT_SECRET", "fsecret")
    assert await mod.main([]) == 2
    out = capsys.readouterr()
    assert "Fix:" in out.err and "skipped FALCON_RO: not an Entra app" in out.out


async def test_there_is_no_flag_that_removes_a_recorded_negative(env, capsys):
    for flag in ("--forget", "--reset", "--clear"):
        with pytest.raises(SystemExit) as ei:
            await mod.main([flag])
        assert ei.value.code == 2
    capsys.readouterr()


# ── added for the controller's decisions (labels, unreadable state, code errors) ──

async def test_discover_names_each_client_by_its_env_label(env, monkeypatch):
    seen = {}

    async def fake_discover(clients, tenants, attempt, *, path=None, now=None, unlock=None, notes=None, labels=None):
        seen["labels"] = labels
        return {}
    monkeypatch.setattr(sd, "discover", fake_discover)
    monkeypatch.setenv("ARM_CLIENT_ID", ARM)
    monkeypatch.setenv("ARM_CLIENT_SECRET", "arm-secret")
    await mod.main(["--discover"])
    assert seen["labels"] == {C1: "DEFENDER_RO", ARM: "ARM"}


async def test_all_tenants_hint_prints_the_env_label_not_the_guid(env, monkeypatch, capsys):
    async def absent(client_id, tenant_id):          # (issued, aadsts) from a real discover() run
        return False, 700016
    monkeypatch.setattr(sd, "make_msal_attempt", lambda secrets, cfg: absent)
    assert await mod.main(["--discover"]) == 0       # absent is settled
    out = capsys.readouterr().out
    assert "note: client DEFENDER_RO absent from all 2 tenants: check its id" in out
    assert not any(C1 in line for line in out.splitlines() if line.startswith("note:"))


async def test_unreadable_state_file_discover_is_one_error_line_and_no_sign_in(env, monkeypatch, tmp_path, capsys):
    unreadable = tmp_path / "spn-tenant-map.json"
    unreadable.mkdir()                               # open() on a directory raises an OSError on every OS
    monkeypatch.setattr(sd, "state_path", lambda: unreadable)
    monkeypatch.setattr(sd, "discover", lambda *a, **k: pytest.fail("an unreadable state file must not sign in"))
    assert await mod.main(["--discover"]) == 1
    captured = capsys.readouterr()
    assert captured.err.count("\n") == 1 and "Fix:" in captured.err and "spn-tenant-map.json" in captured.err


async def test_unreadable_state_file_default_mode_prints_a_note_naming_it(env, monkeypatch, tmp_path, capsys):
    unreadable = tmp_path / "spn-tenant-map.json"
    unreadable.mkdir()
    monkeypatch.setattr(sd, "state_path", lambda: unreadable)
    assert await mod.main([]) == 1
    captured = capsys.readouterr()
    assert "note: state file spn-tenant-map.json cannot be read" in captured.out and captured.err == ""


async def test_a_code_error_in_discovery_is_one_error_line_not_a_traceback(env, monkeypatch, capsys):
    async def boom(*a, **k):
        raise KeyError("detail-that-must-not-print")
    monkeypatch.setattr(sd, "discover", boom)
    assert await mod.main(["--discover"]) == 1
    err = capsys.readouterr().err
    assert err.count("\n") == 1 and "Fix:" in err and "KeyError" in err and "detail-that-must-not-print" not in err


# ── Tenant checks ─────────────────────────────────────────

FIVE = tuple(f"22222222-bbbb-4bbb-8bbb-00000000000{i}" for i in range(1, 6))
CANARY_CONFIG = "canary-config-detail"


async def test_discover_attempts_the_arm_pair_and_prints_no_skip_for_it(env, monkeypatch, capsys):   # F1
    calls = []
    monkeypatch.setenv("ARM_CLIENT_ID", ARM)
    monkeypatch.setenv("ARM_CLIENT_SECRET", "arm-secret")
    monkeypatch.setattr(sd, "discover", _fake(calls, {(ARM, T1): sd.PairOutcome(ARM, T1, "ok", None, "t")}))
    await mod.main(["--discover"])
    out = capsys.readouterr().out
    assert f"{ARM}\t{T1}\tok\t-" in out
    assert "skipped ARM_CLIENT_ID" not in out


async def test_default_mode_prints_the_arm_skip_and_unattempted(env, monkeypatch, capsys):   # F1
    monkeypatch.setenv("ARM_CLIENT_ID", ARM)
    monkeypatch.setenv("ARM_CLIENT_SECRET", "arm-secret")
    monkeypatch.setattr(sd, "discover", lambda *a, **k: pytest.fail("default mode must not sign in"))
    assert await mod.main([]) == 1
    out = capsys.readouterr().out
    assert "skipped ARM_CLIENT_ID: packaging app: --discover only" in out
    assert f"{ARM}\t{T1}\tunattempted\t-" in out


async def test_config_load_failure_is_one_error_line_without_a_traceback(env, monkeypatch, capsys):   # F2
    def bad_load(*a, **k):
        raise RuntimeError(CANARY_CONFIG)
    monkeypatch.setattr(mod, "load_config", bad_load)
    monkeypatch.setattr(sd, "discover", lambda *a, **k: pytest.fail("no sign-in without a config"))
    assert await mod.main(["--discover"]) == 1
    out = capsys.readouterr()
    assert out.err == ("spn-tenant-verify: config could not be loaded (RuntimeError). "
                       "Fix: correct config.local.toml, then rerun.\n")
    assert "Traceback" not in out.out + out.err and CANARY_CONFIG not in out.out + out.err


async def test_ensure_secrets_loaded_failure_is_the_same_one_line(env, monkeypatch, capsys):   # F2
    async def bad():
        raise OSError("canary-keyring-detail")
    monkeypatch.setattr(mod, "ensure_secrets_loaded", bad)
    assert await mod.main([]) == 1
    out = capsys.readouterr()
    assert out.err.startswith("spn-tenant-verify: config could not be loaded (OSError). Fix:")
    assert out.err.count("\n") == 1 and "canary-keyring-detail" not in out.out + out.err


async def test_a_momentary_lock_on_the_state_file_is_retried_not_reported_unreadable(env, monkeypatch, capsys):   # F3
    state = sd.state_path()
    sd.save_map(state, sd.DiscoveryMap((C1,), (T1, T2), {
        (C1, T1): sd.PairOutcome(C1, T1, "ok", None, "t"), (C1, T2): sd.PairOutcome(C1, T2, "absent", 700011, "t")}))
    real_open, real_read_text = builtins.open, Path.read_text
    locked = {"left": 2}                  # two lock refusals, then the file is free (Windows os.replace race)

    def take_lock(file) -> bool:
        if Path(file) == state and locked["left"] > 0:
            locked["left"] -= 1
            return True
        return False

    def flaky_open(file, *a, **k):        # the pre-check's open() (any direct open of the state file)
        if take_lock(file):
            raise PermissionError("another program holds the file")
        return real_open(file, *a, **k)

    def flaky_read_text(self, *a, **k):   # the shared reader's read_text (retries PermissionError)
        if take_lock(self):
            raise PermissionError("another program holds the file")
        return real_read_text(self, *a, **k)

    monkeypatch.setattr(mod, "open", flaky_open, raising=False)
    monkeypatch.setattr(Path, "read_text", flaky_read_text)
    assert await mod.main([]) == 0
    out = capsys.readouterr()
    assert locked["left"] == 0
    assert "cannot be read" not in out.out + out.err and f"{C1}\t{T2}\tabsent\t700011" in out.out


async def test_breaker_placeholders_print_unattempted_and_exit_one(env, monkeypatch, capsys):   # F4
    monkeypatch.setenv("AZURE_TENANT_IDS", ",".join(FIVE))
    calls = []

    async def throttled(client_id, tenant_id):
        calls.append(tenant_id)
        raise sd.TransientAttempt(throttled=True)
    monkeypatch.setattr(sd, "make_msal_attempt", lambda secrets, cfg: throttled)
    assert await mod.main(["--discover"]) == 1
    out = capsys.readouterr().out
    rows = [ln.split("\t") for ln in out.splitlines() if ln.startswith(C1 + "\t")]
    assert len(rows) == 5 and 1 <= len(calls) < 5
    assert sum(r[2] == "error" for r in rows) == len(calls)
    assert sum(r[2] == "unattempted" for r in rows) == 5 - len(calls)
    assert "note: circuit breaker stopped the run after HTTP 429" in out


async def test_a_non_guid_tenant_id_exits_two_before_any_sign_in(env, monkeypatch, capsys):   # F5, R16
    monkeypatch.setenv("AZURE_TENANT_IDS", f"{T1},canary-tenant-not-a-guid")
    monkeypatch.setenv("AZURE_CLIENT_ID", "public-guid")
    monkeypatch.setattr(sd, "discover", lambda *a, **k: pytest.fail("a malformed id must not sign in"))
    assert await mod.main(["--discover"]) == 2
    out = capsys.readouterr()
    assert "skipped AZURE_CLIENT_ID: public client" in out.out      # a bad token must not hide the valid skip lines
    assert out.err.count("\n") == 1 and "AZURE_TENANT_IDS" in out.err and "not a tenant GUID or <name>.onmicrosoft.com" in out.err
    assert "canary-tenant-not-a-guid" not in out.out + out.err and "public-guid" not in out.out + out.err


async def test_a_non_guid_client_id_exits_two_and_names_the_variable_only(env, monkeypatch, capsys):   # F5
    monkeypatch.setenv("DEFENDER_RO_CLIENT_ID", "canary-client-not-a-guid")
    monkeypatch.setattr(sd, "discover", lambda *a, **k: pytest.fail("a malformed id must not sign in"))
    assert await mod.main(["--discover"]) == 2
    out = capsys.readouterr()
    assert "skipped DEFENDER_RW: tier locked" in out.out           # the valid config's skip lines stay visible
    assert out.err.count("\n") == 1 and "DEFENDER_RO_CLIENT_ID" in out.err
    assert "canary-client-not-a-guid" not in out.out + out.err


async def test_corrupt_state_file_default_mode_prints_a_note_naming_it(env, monkeypatch, capsys):   # F7
    sd.state_path().write_text("{ not json", encoding="utf-8")
    assert await mod.main([]) == 1
    assert "note: state file spn-tenant-map.json is corrupt" in capsys.readouterr().out


async def test_default_mode_code_error_never_says_discovery(env, monkeypatch, capsys):   # F7
    def boom(path):
        raise RuntimeError(CANARY_CONFIG)
    monkeypatch.setattr(sd, "_snapshot", boom)
    assert await mod.main([]) == 1
    out = capsys.readouterr()
    assert out.err.count("\n") == 1 and "discovery" not in out.err
    assert "verify stopped on a code error (RuntimeError)" in out.err and CANARY_CONFIG not in out.err


async def test_an_exception_escaping_the_body_is_one_line_and_no_traceback(env, monkeypatch, capsys):   # F8
    def boom(*a, **k):
        raise RuntimeError("canary-escape-detail")
    monkeypatch.setattr(sd, "spn_credentials", boom)
    assert await mod.main(["--discover"]) == 1
    out = capsys.readouterr()
    assert out.err.count("\n") == 1 and "Traceback" not in out.err and "canary-escape-detail" not in out.err


async def test_a_secret_bearing_auth_exception_reaches_neither_stdout_nor_stderr(env, monkeypatch, capsys):   # F8
    import shared.auth as auth

    def boom(*a, **k):
        raise RuntimeError(f"AADSTS7000215 rejected {SECRET} for the tenant")
    monkeypatch.setattr(auth, "get_confidential_app_ephemeral", boom)     # the real make_msal_attempt runs
    assert await mod.main(["--discover"]) == 1
    out = capsys.readouterr()
    assert SECRET not in out.out + out.err and f"{C1}\t{T1}\terror\t7000215" in out.out


def _run_cli(*args):
    env = {**os.environ, "PYTHONPATH": str(ROOT)}                 # shared/ is importable from the repo root
    return subprocess.run([sys.executable, str(ROOT / "utilities" / "spn-tenant-verify.py"), *args],
                          capture_output=True, text=True, env=env, cwd=str(ROOT), timeout=120)


def test_help_exits_zero_in_a_real_process():   # F8
    p = _run_cli("--help")
    assert p.returncode == 0 and "--discover" in p.stdout


def test_forget_exits_two_in_a_real_process():   # F8
    p = _run_cli("--forget")
    assert p.returncode == 2 and "unrecognized arguments" in p.stderr


# ── placeholder predicate, domain tenants, wording ──

DOMAIN = "contoso.onmicrosoft.com"


async def test_a_domain_tenant_is_attempted(env, monkeypatch, capsys):   # R10
    monkeypatch.setenv("AZURE_TENANT_IDS", DOMAIN)
    calls = []
    monkeypatch.setattr(sd, "discover", _fake(calls, {(C1, DOMAIN): sd.PairOutcome(C1, DOMAIN, "ok", None, "t")}))
    assert await mod.main(["--discover"]) == 0
    assert calls[0]["tenants"] == [DOMAIN]
    assert f"{C1}\t{DOMAIN}\tok\t-" in capsys.readouterr().out


async def test_a_guid_and_a_domain_tenant_are_both_attempted(env, monkeypatch, capsys):   # R10
    monkeypatch.setenv("AZURE_TENANT_IDS", f"{T1},{DOMAIN}")
    calls = []
    monkeypatch.setattr(sd, "discover", _fake(calls, {}))
    await mod.main(["--discover"])
    assert sorted(calls[0]["tenants"]) == sorted([T1, DOMAIN])


async def test_a_bare_word_tenant_is_refused_and_the_skip_lines_stay(env, monkeypatch, capsys):   # R10, R16
    monkeypatch.setenv("AZURE_TENANT_IDS", f"{T1},contoso")
    monkeypatch.setenv("AZURE_CLIENT_ID", "public-guid")
    monkeypatch.setattr(sd, "discover", lambda *a, **k: pytest.fail("a malformed id must not sign in"))
    assert await mod.main(["--discover"]) == 2
    out = capsys.readouterr()
    assert "skipped AZURE_CLIENT_ID: public client" in out.out
    assert out.err.count("\n") == 1 and "AZURE_TENANT_IDS" in out.err and "not a tenant GUID or <name>.onmicrosoft.com" in out.err
    assert "contoso" not in out.out + out.err


async def test_a_domain_shaped_client_id_is_still_refused(env, monkeypatch, capsys):   # R10: client ids stay GUID-only
    monkeypatch.setenv("DEFENDER_RO_CLIENT_ID", DOMAIN)
    monkeypatch.setattr(sd, "discover", lambda *a, **k: pytest.fail("a malformed id must not sign in"))
    assert await mod.main(["--discover"]) == 2
    out = capsys.readouterr()
    assert "DEFENDER_RO_CLIENT_ID" in out.err and DOMAIN not in out.out + out.err


async def test_a_permanent_absent_row_without_checked_at_is_absent_in_discover(env, monkeypatch, capsys):   # R09
    calls = []
    monkeypatch.setattr(sd, "discover", _fake(calls, {(C1, T1): sd.PairOutcome(C1, T1, "absent", 700016, ""),
                                                       (C1, T2): sd.PairOutcome(C1, T2, "absent", 700016, "t")}))
    assert await mod.main(["--discover"]) == 0
    assert f"{C1}\t{T1}\tabsent\t700016" in capsys.readouterr().out


async def test_a_stored_permanent_absent_row_without_checked_at_is_absent_in_default_mode(env, monkeypatch, capsys):   # R09
    monkeypatch.setattr(sd, "discover", lambda *a, **k: pytest.fail("default mode must not sign in"))
    sd.save_map(sd.state_path(), sd.DiscoveryMap((C1,), (T1, T2), {
        (C1, T1): sd.PairOutcome(C1, T1, "ok", None, "t"), (C1, T2): sd.PairOutcome(C1, T2, "absent", 700016, "")}))
    assert await mod.main([]) == 0
    assert f"{C1}\t{T2}\tabsent\t700016" in capsys.readouterr().out


# ── a tenant is a GUID or <name>.onmicrosoft.com, nothing else ──

CANARY_TENANT = "FakeFakeFakeFakeFake0000.NotReal0.FAKE00"   # fake, secret-shaped dotted token
_ALPHA = string.ascii_letters + string.digits + "-_~"


async def test_a_guid_tenant_is_attempted(env, monkeypatch, capsys):   # R10 guard: GUIDs stay accepted
    calls = []
    monkeypatch.setattr(sd, "discover", _fake(calls, {}))
    await mod.main(["--discover"])
    assert calls[0]["tenants"] == [T1, T2]


async def test_an_uppercase_onmicrosoft_tenant_is_attempted_lowercased(env, monkeypatch, capsys):   # T08
    monkeypatch.setenv("AZURE_TENANT_IDS", DOMAIN.upper())
    calls = []
    monkeypatch.setattr(sd, "discover", _fake(calls, {(C1, DOMAIN): sd.PairOutcome(C1, DOMAIN, "ok", None, "t")}))
    assert await mod.main(["--discover"]) == 0
    assert calls[0]["tenants"] == [DOMAIN]
    assert f"{C1}\t{DOMAIN}\tok\t-" in capsys.readouterr().out


async def test_a_custom_domain_tenant_is_refused_before_any_sign_in(env, monkeypatch, capsys):   # T08
    monkeypatch.setenv("AZURE_TENANT_IDS", f"{T1},contoso.com")
    monkeypatch.setattr(sd, "discover", lambda *a, **k: pytest.fail("a custom domain must not sign in"))
    assert await mod.main(["--discover"]) == 2
    out = capsys.readouterr()
    assert out.err.count("\n") == 1 and "AZURE_TENANT_IDS" in out.err and "custom domains are not accepted here" in out.err
    assert "contoso.com" not in out.out + out.err


async def test_a_secret_shaped_dotted_tenant_is_refused_and_never_printed_or_stored(env, monkeypatch, capsys):   # T08
    monkeypatch.setenv("AZURE_TENANT_IDS", f"{T1},{CANARY_TENANT}")
    monkeypatch.setattr(sd, "discover", lambda *a, **k: pytest.fail("a secret-shaped token must not sign in"))
    for argv in (["--discover"], []):
        assert await mod.main(argv) == 2
    out = capsys.readouterr()
    assert CANARY_TENANT not in out.out + out.err
    state = sd.state_path()
    assert not state.exists() or CANARY_TENANT not in state.read_text(encoding="utf-8")


def test_random_dotted_40_char_strings_are_never_accepted_as_tenants():   # regression, fixed seed
    rng = random.Random(20261019)
    strings = []
    for _ in range(1000):
        body = "".join(rng.choice(_ALPHA) for _ in range(38))
        a, b = sorted(rng.sample(range(1, 38), 2))
        strings.append(".".join((body[:a], body[a:b], body[b:])))
    assert all(len(s) == 40 and s.count(".") == 2 for s in strings)
    accepted = [s for s in strings if mod._malformed({}, [s], {}) is None]
    assert accepted == []
