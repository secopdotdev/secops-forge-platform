"""Tests for shared.config — load(), getenv_required(), get_falcon_base_url()."""
from __future__ import annotations

import pytest
from pathlib import Path
from shared.config import get_falcon_base_url, falconpy_base_url


# ── SEC-03: assert_keyring_safe() structural deny-list ────────────────────────

def test_assert_keyring_safe_refuses_vault_password():
    from shared.config import assert_keyring_safe
    with pytest.raises(ValueError, match="VAULT_PASSWORD"):
        assert_keyring_safe("VAULT_PASSWORD")


@pytest.mark.parametrize("key", [
    "DEFENDER_RO_CLIENT_SECRET", "AZURE_TENANT_ID", "FALCON_AUTO_RW_CLIENT_SECRET",
])
def test_assert_keyring_safe_allows_non_denied_keys(key):
    from shared.config import assert_keyring_safe
    assert_keyring_safe(key)  # must not raise


def test_keyring_deny_list_contains_exactly_vault_password():
    """Documents the current deny-list membership; extend deliberately, not silently."""
    from shared.config import KEYRING_DENY_LIST, VAULT_PASSWORD_KEY
    assert KEYRING_DENY_LIST == frozenset({VAULT_PASSWORD_KEY})


# ── get_falcon_base_url() ─────────────────────────────────────────────────────

def test_get_falcon_base_url_returns_falcon_cloud(monkeypatch):
    monkeypatch.setenv("FALCON_CLOUD", "us-2")
    assert get_falcon_base_url() == "us-2"


def test_get_falcon_base_url_defaults_to_us1(monkeypatch):
    monkeypatch.delenv("FALCON_CLOUD", raising=False)
    assert get_falcon_base_url() == "us-1"


# ── falconpy_base_url() ───────────────────────────────────────────────────────

def test_falconpy_base_url_us1():
    assert falconpy_base_url("us-1") == "us1"


def test_falconpy_base_url_us2():
    assert falconpy_base_url("us-2") == "us2"


def test_falconpy_base_url_eu1():
    assert falconpy_base_url("eu-1") == "eu1"


def test_falconpy_base_url_us_gov_1():
    assert falconpy_base_url("us-gov-1") == "usgov1"


def test_falconpy_base_url_passes_through_unrecognized_value():
    assert falconpy_base_url("https://api.crowdstrike.com") == "https://api.crowdstrike.com"


# ── load() ────────────────────────────────────────────────────────────────────

def test_load_creates_config_toml_when_absent(tmp_path):
    """load() with no files writes defaults to config.toml and returns AppConfig."""
    from shared.config import load
    cfg = load(root=tmp_path)
    assert (tmp_path / "config.toml").exists()
    assert cfg.poll.interval_seconds == 60
    assert cfg.http.connect_timeout_seconds == 10


def test_load_includes_netbox_defaults(tmp_path):
    """load() exposes the NetBox config section with its page_size default."""
    from shared.config import load
    cfg = load(root=tmp_path)
    assert cfg.netbox.page_size == 100


def test_load_reads_config_toml_override(tmp_path):
    """load() applies a config.toml override; unspecified keys stay at default."""
    import tomli_w
    (tmp_path / "config.toml").write_bytes(
        tomli_w.dumps({"poll": {"interval_seconds": 120}}).encode()
    )
    from shared.config import load
    cfg = load(root=tmp_path)
    assert cfg.poll.interval_seconds == 120
    assert cfg.poll.min_interval_seconds == 30  # default preserved


def test_load_local_override_wins(tmp_path):
    """config.local.toml values override config.toml."""
    import tomli_w
    (tmp_path / "config.toml").write_bytes(
        tomli_w.dumps({"http": {"connect_timeout_seconds": 10}}).encode()
    )
    (tmp_path / "config.local.toml").write_bytes(
        tomli_w.dumps({"http": {"connect_timeout_seconds": 99}}).encode()
    )
    from shared.config import load
    cfg = load(root=tmp_path)
    assert cfg.http.connect_timeout_seconds == 99


def test_load_missing_local_toml_silently_ignored(tmp_path):
    """Missing config.local.toml does not raise."""
    from shared.config import load
    cfg = load(root=tmp_path)
    assert cfg.proxy.https_proxy == ""


def test_load_partial_section_keeps_defaults(tmp_path):
    """A section with only some keys leaves the rest at default."""
    import tomli_w
    (tmp_path / "config.toml").write_bytes(
        tomli_w.dumps({"pim": {"anti_thrash_minutes": 10}}).encode()
    )
    from shared.config import load
    cfg = load(root=tmp_path)
    assert cfg.pim.anti_thrash_minutes == 10
    assert cfg.pim.recovery_hours == 6


def test_load_all_sections_present(tmp_path):
    """AppConfig has every expected section."""
    from shared.config import load
    cfg = load(root=tmp_path)
    assert cfg.poll is not None
    assert cfg.hunt is not None
    assert cfg.defender is not None
    assert cfg.pim is not None
    assert cfg.http is not None
    assert cfg.proxy is not None


def test_load_proxy_defaults(tmp_path):
    """Proxy defaults are empty strings (no proxy by default)."""
    from shared.config import load
    cfg = load(root=tmp_path)
    assert cfg.proxy.https_proxy == ""
    assert cfg.proxy.ca_bundle == ""


# ── getenv_required() ─────────────────────────────────────────────────────────

def test_getenv_required_returns_primary(monkeypatch):
    monkeypatch.setenv("MY_KEY", "primary_value")
    from shared.config import getenv_required
    assert getenv_required("MY_KEY") == "primary_value"


def test_getenv_required_uses_first_non_empty_fallback(monkeypatch):
    monkeypatch.delenv("PRIMARY", raising=False)
    monkeypatch.setenv("FALLBACK_A", "fa")
    monkeypatch.setenv("FALLBACK_B", "fb")
    from shared.config import getenv_required
    assert getenv_required("PRIMARY", "FALLBACK_A", "FALLBACK_B") == "fa"


def test_getenv_required_skips_empty_string_primary(monkeypatch):
    """Empty string counts as missing — falls through to backup."""
    monkeypatch.setenv("PRIMARY", "")
    monkeypatch.setenv("BACKUP", "real")
    from shared.config import getenv_required
    assert getenv_required("PRIMARY", "BACKUP") == "real"


def test_getenv_required_exits_with_all_names_in_message(monkeypatch):
    monkeypatch.delenv("GONE_VAR", raising=False)
    monkeypatch.delenv("ALSO_GONE", raising=False)
    from shared.config import getenv_required
    with pytest.raises(SystemExit) as exc_info:
        getenv_required("GONE_VAR", "ALSO_GONE")
    msg = str(exc_info.value)
    assert "GONE_VAR" in msg
    assert "run.ps1" in msg


def test_getenv_required_single_name_in_exit_message(monkeypatch):
    monkeypatch.delenv("ONLY_NAME", raising=False)
    from shared.config import getenv_required
    with pytest.raises(SystemExit) as exc_info:
        getenv_required("ONLY_NAME")
    assert "ONLY_NAME" in str(exc_info.value)


def test_getenv_required_does_not_exit_when_found(monkeypatch):
    """Verify no SystemExit when the variable is present."""
    monkeypatch.setenv("PRESENT_VAR", "value")
    from shared.config import getenv_required
    result = getenv_required("PRESENT_VAR")
    assert result == "value"


# ── LEGACY_KEY_ALIASES ────────────────────────────────────────────────────────

def test_legacy_key_aliases_contains_known_renames():
    from shared.config import LEGACY_KEY_ALIASES
    assert LEGACY_KEY_ALIASES["MS_TENANT_ID"] == "AZURE_TENANT_ID"
    assert LEGACY_KEY_ALIASES["FALCON_CLIENT_ID"] == "FALCON_RO_CLIENT_ID"
    assert LEGACY_KEY_ALIASES["DEFENDER_CLIENT_SECRET"] == "DEFENDER_RO_CLIENT_SECRET"


# ── PimConfig.request_delay_seconds ───────────────────────────────────────────

def test_pim_config_default_request_delay_is_zero(tmp_path):
    from shared.config import load
    cfg = load(root=tmp_path)
    assert cfg.pim.request_delay_seconds == 0


def test_load_pim_request_delay_from_toml(tmp_path):
    import tomli_w
    (tmp_path / "config.toml").write_bytes(
        tomli_w.dumps({"pim": {"request_delay_seconds": 5}}).encode()
    )
    from shared.config import load
    cfg = load(root=tmp_path)
    assert cfg.pim.request_delay_seconds == 5


def test_load_pim_request_delay_local_override(tmp_path):
    import tomli_w
    (tmp_path / "config.toml").write_bytes(
        tomli_w.dumps({"pim": {"request_delay_seconds": 5}}).encode()
    )
    (tmp_path / "config.local.toml").write_bytes(
        tomli_w.dumps({"pim": {"request_delay_seconds": 30}}).encode()
    )
    from shared.config import load
    cfg = load(root=tmp_path)
    assert cfg.pim.request_delay_seconds == 30


# ── write_pim_request_delay() ─────────────────────────────────────────────────

def test_write_pim_request_delay_creates_local_toml(tmp_path):
    from shared.config import write_pim_request_delay, load
    result = write_pim_request_delay(15, root=tmp_path)
    assert result is True
    assert (tmp_path / "config.local.toml").exists()
    cfg = load(root=tmp_path)
    assert cfg.pim.request_delay_seconds == 15


def test_write_pim_request_delay_updates_existing_preserves_other_keys(tmp_path):
    import tomli_w
    (tmp_path / "config.local.toml").write_bytes(
        tomli_w.dumps({"http": {"connect_timeout_seconds": 42}}).encode()
    )
    from shared.config import write_pim_request_delay, load
    write_pim_request_delay(10, root=tmp_path)
    cfg = load(root=tmp_path)
    assert cfg.pim.request_delay_seconds == 10
    assert cfg.http.connect_timeout_seconds == 42


def test_write_pim_request_delay_overwrites_previous_value(tmp_path):
    from shared.config import write_pim_request_delay, load
    write_pim_request_delay(5, root=tmp_path)
    write_pim_request_delay(120, root=tmp_path)
    cfg = load(root=tmp_path)
    assert cfg.pim.request_delay_seconds == 120


def test_write_pim_request_delay_returns_false_on_error(tmp_path, monkeypatch):
    import os
    from shared.config import write_pim_request_delay
    monkeypatch.setattr(os, "replace", lambda *_: (_ for _ in ()).throw(OSError("disk full")))
    result = write_pim_request_delay(5, root=tmp_path)
    assert result is False


# ── PimConfig schedule fields ─────────────────────────────────────────────────

def test_pim_config_schedule_defaults(tmp_path):
    """PimConfig schedule fields have correct code defaults."""
    from shared.config import load
    cfg = load(root=tmp_path)
    assert cfg.pim.schedule_enabled is False
    assert cfg.pim.schedule_time == "07:00"
    assert cfg.pim.schedule_justification == "Daily scheduled PIM activation"
    assert cfg.pim.schedule_planes == "both"


def test_pim_config_schedule_loaded_from_toml(tmp_path):
    """PimConfig schedule fields are loaded from config.toml."""
    import tomli_w
    (tmp_path / "config.toml").write_bytes(
        tomli_w.dumps({
            "pim": {
                "schedule_enabled": True,
                "schedule_time": "08:30",
                "schedule_justification": "SOC morning activation",
                "schedule_planes": "entra",
            }
        }).encode()
    )
    from shared.config import load
    cfg = load(root=tmp_path)
    assert cfg.pim.schedule_enabled is True
    assert cfg.pim.schedule_time == "08:30"
    assert cfg.pim.schedule_justification == "SOC morning activation"
    assert cfg.pim.schedule_planes == "entra"


def test_pim_config_schedule_local_override_wins(tmp_path):
    """config.local.toml schedule values override config.toml."""
    import tomli_w
    (tmp_path / "config.toml").write_bytes(
        tomli_w.dumps({"pim": {"schedule_time": "07:00"}}).encode()
    )
    (tmp_path / "config.local.toml").write_bytes(
        tomli_w.dumps({"pim": {"schedule_time": "09:15", "schedule_planes": "arm"}}).encode()
    )
    from shared.config import load
    cfg = load(root=tmp_path)
    assert cfg.pim.schedule_time == "09:15"
    assert cfg.pim.schedule_planes == "arm"


# ── write_pim_schedule() ──────────────────────────────────────────────────────

def test_write_pim_schedule_creates_local_toml(tmp_path):
    """write_pim_schedule creates config.local.toml when absent."""
    from shared.config import write_pim_schedule, load
    result = write_pim_schedule(
        enabled=True, time="08:00",
        justification="Morning shift", planes="both",
        root=tmp_path,
    )
    assert result is True
    assert (tmp_path / "config.local.toml").exists()
    cfg = load(root=tmp_path)
    assert cfg.pim.schedule_enabled is True
    assert cfg.pim.schedule_time == "08:00"
    assert cfg.pim.schedule_justification == "Morning shift"
    assert cfg.pim.schedule_planes == "both"


def test_write_pim_schedule_persists_all_four_keys(tmp_path):
    """write_pim_schedule persists all four schedule keys in one call."""
    from shared.config import write_pim_schedule, load
    write_pim_schedule(
        enabled=False, time="22:30",
        justification="Night run", planes="arm",
        root=tmp_path,
    )
    cfg = load(root=tmp_path)
    assert cfg.pim.schedule_enabled is False
    assert cfg.pim.schedule_time == "22:30"
    assert cfg.pim.schedule_justification == "Night run"
    assert cfg.pim.schedule_planes == "arm"


def test_write_pim_schedule_preserves_other_keys(tmp_path):
    """write_pim_schedule does not clobber other keys in config.local.toml."""
    import tomli_w
    (tmp_path / "config.local.toml").write_bytes(
        tomli_w.dumps({"http": {"connect_timeout_seconds": 42},
                       "pim": {"request_delay_seconds": 7}}).encode()
    )
    from shared.config import write_pim_schedule, load
    write_pim_schedule(
        enabled=True, time="07:00",
        justification="Daily scheduled PIM activation", planes="both",
        root=tmp_path,
    )
    cfg = load(root=tmp_path)
    assert cfg.http.connect_timeout_seconds == 42
    assert cfg.pim.request_delay_seconds == 7
    assert cfg.pim.schedule_enabled is True


def test_write_pim_schedule_overwrites_previous(tmp_path):
    """write_pim_schedule replaces schedule keys on a second call."""
    from shared.config import write_pim_schedule, load
    write_pim_schedule(enabled=True, time="07:00", justification="first", planes="both", root=tmp_path)
    write_pim_schedule(enabled=False, time="08:00", justification="second", planes="entra", root=tmp_path)
    cfg = load(root=tmp_path)
    assert cfg.pim.schedule_enabled is False
    assert cfg.pim.schedule_time == "08:00"
    assert cfg.pim.schedule_justification == "second"
    assert cfg.pim.schedule_planes == "entra"


def test_write_pim_schedule_returns_false_on_error(tmp_path, monkeypatch):
    """write_pim_schedule returns False on I/O error."""
    import os
    from shared.config import write_pim_schedule
    monkeypatch.setattr(os, "replace", lambda *_: (_ for _ in ()).throw(OSError("fail")))
    result = write_pim_schedule(
        enabled=True, time="07:00",
        justification="x", planes="both",
        root=tmp_path,
    )
    assert result is False


# ── PIM-03: multi-time scheduling (schedule_times / effective_schedule_times) ─

def test_pim_config_schedule_times_default_is_empty_list(tmp_path):
    """PimConfig.schedule_times defaults to [] -- an untouched config keeps
    single-time semantics via effective_schedule_times() fallback."""
    from shared.config import load
    cfg = load(root=tmp_path)
    assert cfg.pim.schedule_times == []


def test_effective_schedule_times_falls_back_to_single_time(tmp_path):
    """effective_schedule_times() returns [schedule_time] when schedule_times unset --
    the exact back-compat contract for pre-PIM-03 config.local.toml files."""
    from shared.config import load, effective_schedule_times
    cfg = load(root=tmp_path)
    assert effective_schedule_times(cfg.pim) == ["07:00"]


def test_effective_schedule_times_prefers_multi_time_list(tmp_path):
    """effective_schedule_times() returns schedule_times verbatim when non-empty."""
    import tomli_w
    (tmp_path / "config.local.toml").write_bytes(
        tomli_w.dumps({"pim": {"schedule_times": ["07:00", "13:00", "19:00"]}}).encode()
    )
    from shared.config import load, effective_schedule_times
    cfg = load(root=tmp_path)
    assert effective_schedule_times(cfg.pim) == ["07:00", "13:00", "19:00"]


def test_write_pim_schedule_times_persists_list_and_syncs_legacy_field(tmp_path):
    """write_pim_schedule(times=[...]) persists schedule_times AND keeps the
    legacy schedule_time field in sync as times[0] for old single-time readers."""
    from shared.config import write_pim_schedule, load
    write_pim_schedule(
        enabled=True, time="ignored-when-times-given",
        justification="Multi-window PIM", planes="both",
        times=["07:00", "13:00", "19:00"],
        root=tmp_path,
    )
    cfg = load(root=tmp_path)
    assert cfg.pim.schedule_times == ["07:00", "13:00", "19:00"]
    assert cfg.pim.schedule_time == "07:00"  # kept in sync as times[0]


def test_write_pim_schedule_legacy_call_leaves_schedule_times_untouched(tmp_path):
    """A caller that omits `times` (legacy contract) does not blank out a
    schedule_times list a PREVIOUS multi-time call already persisted."""
    from shared.config import write_pim_schedule, load
    write_pim_schedule(
        enabled=True, time="07:00", justification="first", planes="both",
        times=["07:00", "13:00"], root=tmp_path,
    )
    # Second call, legacy signature (no `times` kwarg at all) -- must not erase
    # the schedule_times list written above.
    write_pim_schedule(
        enabled=True, time="08:00", justification="second", planes="both",
        root=tmp_path,
    )
    cfg = load(root=tmp_path)
    assert cfg.pim.schedule_times == ["07:00", "13:00"]
    assert cfg.pim.schedule_time == "08:00"


def test_write_pim_schedule_empty_times_list_behaves_as_legacy(tmp_path):
    """Passing times=[] (falsy) is treated identically to omitting `times`."""
    from shared.config import write_pim_schedule, load
    write_pim_schedule(
        enabled=True, time="10:00", justification="x", planes="both",
        times=[], root=tmp_path,
    )
    cfg = load(root=tmp_path)
    assert cfg.pim.schedule_time == "10:00"
    assert cfg.pim.schedule_times == []


# ── load_tunables() ───────────────────────────────────────────────────────────

import os
import shared.config as cfg


def test_load_tunables_sets_only_when_blank(tmp_path, monkeypatch):
    (tmp_path / ".env").write_text(
        "DEFENDER_INTERVAL_SECONDS=900\nHUNT_ROW_LIMIT=50\n", encoding="utf-8")
    monkeypatch.delenv("DEFENDER_INTERVAL_SECONDS", raising=False)
    monkeypatch.setenv("HUNT_ROW_LIMIT", "999")  # already set → must NOT change
    n = cfg.load_tunables(root=tmp_path)
    assert os.environ["DEFENDER_INTERVAL_SECONDS"] == "900"
    assert os.environ["HUNT_ROW_LIMIT"] == "999"
    assert n == 1


def test_load_tunables_missing_file_is_noop(tmp_path):
    assert cfg.load_tunables(root=tmp_path) == 0


def _fake_keyring(monkeypatch, store):
    import keyring
    monkeypatch.setattr(keyring, "get_password", lambda svc, key: store.get(key))
    monkeypatch.setattr(keyring, "set_password",
                        lambda svc, key, val: store.__setitem__(key, val))


def test_no_keyring_backend_keeps_exported_variables(monkeypatch):
    """A headless Linux host has no OS keyring: scripts must run on the exported variables."""
    import keyring
    import keyring.errors

    def _no_backend(svc, key):
        raise keyring.errors.NoKeyringError("no backend")

    monkeypatch.setattr(keyring, "get_password", _no_backend)
    monkeypatch.setattr(cfg, "_find_env_file", lambda: None)
    monkeypatch.setenv("DEFENDER_TENANT_ID", "from-the-shell")
    cfg._ensure_secrets_loaded_sync()
    assert os.environ["DEFENDER_TENANT_ID"] == "from-the-shell"


def test_keyring_overrides_stale_env(monkeypatch):
    store = {cfg.KEYRING_KEYS_SENTINEL: "DEFENDER_TENANT_ID",
             "DEFENDER_TENANT_ID": "real-from-vault"}
    _fake_keyring(monkeypatch, store)
    # An RO bundle takes priority over the keyring warm path unconditionally —
    # force "no RO bundle" so this test isolates the warm-keyring override behavior.
    monkeypatch.setattr(cfg, "_find_env_file", lambda: None)
    monkeypatch.setenv("DEFENDER_TENANT_ID", "stale-from-registry")
    cfg._ensure_secrets_loaded_sync()
    assert os.environ["DEFENDER_TENANT_ID"] == "real-from-vault"


def test_stale_ro_residue_in_keyring_not_warm_loaded_without_bundle(monkeypatch, tmp_path):
    store = {
        cfg.KEYRING_KEYS_SENTINEL: "DEFENDER_RO_CLIENT_ID,DEFENDER_TENANT_ID",
        "DEFENDER_RO_CLIENT_ID": "stale-ro-secret-from-pre-upgrade-host",
        "DEFENDER_TENANT_ID": "t",
    }
    _fake_keyring(monkeypatch, store)
    # No RO bundle present on disk -- the exact "legacy host mid-upgrade" scenario.
    # _repo_root() must be isolated to an empty tmp_path: the real repo root can
    # legitimately have a stale secrets-ro.7z sitting in it,
    # which would make ro_bundle_present true
    # here and defeat the fail-closed assertion below.
    monkeypatch.setattr(cfg, "_find_env_file", lambda: None)
    monkeypatch.setattr(cfg, "_repo_root", lambda: tmp_path)
    monkeypatch.delenv("DEFENDER_RO_CLIENT_ID", raising=False)
    monkeypatch.setenv("DEFENDER_TENANT_ID", "stale-registry-value")

    cfg._ensure_secrets_loaded_sync()

    # RO-shaped residue must NOT be warm-loaded without a live bundle to re-auth against.
    assert "DEFENDER_RO_CLIENT_ID" not in os.environ
    # Non-RO keys are unaffected -- this is a targeted fail-closed, not a blanket refusal.
    assert os.environ["DEFENDER_TENANT_ID"] == "t"


def test_is_ro_shaped_key():
    assert cfg._is_ro_shaped_key("DEFENDER_RO_CLIENT_ID") is True
    assert cfg._is_ro_shaped_key("SENTINEL_RO_CLIENT_SECRET") is True
    assert cfg._is_ro_shaped_key("DEFENDER_RW_CLIENT_ID") is False
    assert cfg._is_ro_shaped_key("AZURE_TENANT_ID") is False


def test_is_ro_shaped_key_does_not_collide_with_auto_rw():
    """Assumption A1 / Pitfall 2 guard (CRIT-01): an AUTO_RW-tier key name (per
    shared.secrets.is_auto_rw's real ``_AUTO_RW_`` naming convention) must never be
    treated as RO-shaped -- otherwise CRIT-01's env-inheritance short-circuit could
    silently downgrade a bare AUTO_RW warm-load into "already have full RO," under-
    authenticating a script that needed the richer interactive-RO credential set."""
    from shared.secrets import is_auto_rw

    real_auto_rw_names = [
        "FALCON_AUTO_RW_CLIENT_ID",
        "DEFENDER_AUTO_RW_CLIENT_ID",
        "SENTINEL_INGEST_AUTO_RW_CLIENT_ID",
        "SENTINEL_INGEST_AUTO_RW_CLIENT_SECRET",
    ]
    for name in real_auto_rw_names:
        assert is_auto_rw(name) is True, f"{name} should be recognized as AUTO_RW"
        assert cfg._is_ro_shaped_key(name) is False, (
            f"{name} is AUTO_RW-tier and must not be treated as RO-shaped "
            "(would silently downgrade CRIT-01's short-circuit)"
        )

    real_ro_names = ["FALCON_RO_CLIENT_ID", "DEFENDER_RO_CLIENT_ID", "SENTINEL_RO_CLIENT_ID"]
    for name in real_ro_names:
        assert cfg._is_ro_shaped_key(name) is True
        assert is_auto_rw(name) is False


def test_vault_password_never_loaded_from_keyring(monkeypatch):
    store = {cfg.KEYRING_KEYS_SENTINEL: "VAULT_PASSWORD,DEFENDER_TENANT_ID",
             "VAULT_PASSWORD": "hunter2", "DEFENDER_TENANT_ID": "t"}
    _fake_keyring(monkeypatch, store)
    monkeypatch.setattr(cfg, "_find_env_file", lambda: None)
    monkeypatch.delenv("VAULT_PASSWORD", raising=False)
    cfg._ensure_secrets_loaded_sync()
    assert os.environ.get("VAULT_PASSWORD") in (None, "")
    assert os.environ.get("DEFENDER_TENANT_ID") == "t"  # other keys still load


def test_cold_path_excludes_vault_password(monkeypatch, tmp_path):
    # Empty store => sentinel absent => cold path (decrypt + store).
    store: dict = {}

    def _get(svc, key):
        return store.get(key)

    def _set(svc, key, val):
        store[key] = val

    import keyring
    monkeypatch.setattr(keyring, "get_password", _get)
    monkeypatch.setattr(keyring, "set_password", _set)

    fake_archive = tmp_path / ".env.7z"
    fake_archive.write_bytes(b"x")
    monkeypatch.setattr(cfg, "_find_env_file", lambda: fake_archive)
    monkeypatch.setattr(
        cfg, "_decrypt_env",
        lambda p: "VAULT_PASSWORD=hunter2\nDEFENDER_TENANT_ID=t\n",
    )
    monkeypatch.delenv("VAULT_PASSWORD", raising=False)

    cfg._ensure_secrets_loaded_sync()

    assert "VAULT_PASSWORD" not in store                      # not stored to keyring
    assert "VAULT_PASSWORD" not in store.get(cfg.KEYRING_KEYS_SENTINEL, "")  # not in sentinel
    assert store.get("DEFENDER_TENANT_ID") == "t"             # normal key stored
    assert os.environ.get("VAULT_PASSWORD") in (None, "")     # not leaked to env


# ── RO-unattended fallback to AUTO_RW (ensure_secrets_loaded) ──────────────────

def test_ro_non_interactive_falls_back_to_auto_rw(monkeypatch, tmp_path):
    from shared import secrets as _secrets
    # shared.secrets.AuthError isn't a module-level name (it's imported locally
    # inside the functions that raise it) -- import the real class from its home
    # module so the test raises the same exception type the impl catches.
    from shared.auth import AuthError

    fake_bundle = tmp_path / _secrets.RO_BUNDLE
    fake_bundle.write_bytes(b"x")
    monkeypatch.setattr(cfg, "_find_env_file", lambda: fake_bundle)
    monkeypatch.setattr(cfg, "_repo_root", lambda: tmp_path)

    async def _raise_non_interactive(*a, **kw):
        raise AuthError(
            "RO unlock requires an interactive session (no TTY/Jupyter and no "
            "web consumer) -- device-code auth cannot be completed unattended."
        )

    auto_rw_called = {"n": 0}

    async def _fake_load_auto_rw(*a, **kw):
        auto_rw_called["n"] += 1
        os.environ["FALCON_AUTO_RW_CLIENT_ID"] = "from-auto-rw"

    monkeypatch.setattr(_secrets, "unlock_ro_via_web", _raise_non_interactive)
    monkeypatch.setattr(_secrets, "load_auto_rw", _fake_load_auto_rw)
    monkeypatch.delenv("FALCON_AUTO_RW_CLIENT_ID", raising=False)

    cfg._ensure_secrets_loaded_sync()

    assert auto_rw_called["n"] == 1
    assert os.environ["FALCON_AUTO_RW_CLIENT_ID"] == "from-auto-rw"


def test_ro_other_failures_do_not_trigger_auto_rw_fallback(monkeypatch, tmp_path):
    from shared import secrets as _secrets

    fake_bundle = tmp_path / _secrets.RO_BUNDLE
    fake_bundle.write_bytes(b"x")
    monkeypatch.setattr(cfg, "_find_env_file", lambda: fake_bundle)
    monkeypatch.setattr(cfg, "_repo_root", lambda: tmp_path)

    async def _raise_wrong_password(*a, **kw):
        raise RuntimeError("RO passphrase incorrect (bundle decryption failed).")

    auto_rw_called = {"n": 0}

    async def _fake_load_auto_rw(*a, **kw):
        auto_rw_called["n"] += 1

    monkeypatch.setattr(_secrets, "unlock_ro_via_web", _raise_wrong_password)
    monkeypatch.setattr(_secrets, "load_auto_rw", _fake_load_auto_rw)

    cfg._ensure_secrets_loaded_sync()

    # A wrong-passphrase failure is a real error, not a "no interactive session"
    # condition -- must NOT silently fall back to a different credential tier.
    assert auto_rw_called["n"] == 0
