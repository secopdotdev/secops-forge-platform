"""Guard the VAULT vs TUNABLE template split (spec 2026-06-09, updated for two-tier 2026-06-10).

After the two-tier secrets migration, the single `.env.template` was split into:
  ro-template.env  — RO creds + non-secret identity/config  (decrypts zero-touch)
  rw-template.env  — RW/destructive creds only              (interactive passphrase)
Tests that previously read `.env.template` now read both new templates as a union.
"""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

_TEMPLATE_RO  = ROOT / "ro-template.env"
_TEMPLATE_RW  = ROOT / "rw-template.env"
_TEMPLATE_EX  = ROOT / "env-template.env"


def _keys(path: Path) -> set[str]:
    keys: set[str] = set()
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        keys.add(line.partition("=")[0].strip())
    return keys


def _vault_keys() -> set[str]:
    """Union of keys across both vault templates (RO + RW)."""
    return _keys(_TEMPLATE_RO) | _keys(_TEMPLATE_RW)


# Substrings marking a value as VAULT (secret/customer/auth) — must never
# appear in the plaintext tunable template.
_VAULT_MARKERS = ("SECRET", "API_KEY", "CLIENT_ID", "TENANT_ID",
                  "WORKSPACE_ID", "BASE_URL", "SUBSCRIPTION_ID",
                  "RESOURCE_GROUP", "WORKSPACE_NAME", "SENDER_UPN",
                  "CUSTOMER_SLUG", "MATCHER", "FALCON_CLOUD", "NETBOX_URL")

# Documented false positives: keys that trip a _VAULT_MARKERS substring but
# are genuinely non-secret path/config tunables, not vault-class credentials.
# SECOPS_FORGE_SECRETS_DIR (07-01, D-07) is an operator path override for the
# secrets-BUNDLE search directory -- the marker match is purely lexical
# ("SECRETS_DIR" contains the "SECRET" substring), not a real secret value.
# The var name is locked by an operator-approved design decision (D-07) and
# is never routed to the keyring -- see shared/secrets.py::_resolve_secrets_dir.
# See docs/project-tracker.md gap-042 for the related run.py::_is_secret note.
_KNOWN_NON_SECRET_FALSE_POSITIVES = frozenset({"SECOPS_FORGE_SECRETS_DIR"})


def test_vault_and_tunable_keys_are_disjoint():
    vault = _vault_keys()
    tunable = _keys(_TEMPLATE_EX)
    assert vault & tunable == set(), f"keys in BOTH templates: {vault & tunable}"


def test_tunable_template_has_no_vault_markers():
    tunable = _keys(_TEMPLATE_EX) - _KNOWN_NON_SECRET_FALSE_POSITIVES
    leaked = {k for k in tunable if any(m in k.upper() for m in _VAULT_MARKERS)}
    assert leaked == set(), f"vault-class keys leaked into env-template.env: {leaked}"


def test_vault_template_has_no_pure_tunables():
    vault = _vault_keys()
    tunables = {
        "AZURE_AUTH_MODE", "DEFENDER_QUERY", "DEFENDER_INTERVAL_SECONDS",
        "DEFENDER_SCOPE", "DEFENDER_OUTPUT_CSV",
        "NETBOX_PAGE_SIZE", "HUNT_ROW_LIMIT", "HUNT_CA_BUNDLE",
        "HUNT_NO_VERIFY_SSL", "HUNT_PROXY", "PIM_JUSTIFICATION",
        "AZURE_PIM_REQUEST_DELAY", "PIM_NO_COLOR", "PIM_TROUBLESHOOTER_DISABLE",
        "PIM_TROUBLESHOOTER_DRYRUN", "PIM_TROUBLESHOOTER_NO_TOAST",
        "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "ZSCALER_CA_BUNDLE",
        "SSL_CERT_FILE", "HTTPS_PROXY", "HTTP_PROXY",
    }
    leaked = vault & tunables
    assert leaked == set(), f"tunables present in vault templates: {leaked}"


def test_vault_password_not_a_routable_key_in_either():
    assert "VAULT_PASSWORD" not in _keys(_TEMPLATE_EX)
    assert "VAULT_PASSWORD" not in _vault_keys()


def test_env_ro_template_has_pim_schedule_keys():
    """PIM schedule tunables are non-secret defaults — they live in env-template.env, not the vault template."""
    keys = _keys(_TEMPLATE_EX)
    expected = {
        "PIM_SCHEDULE_ENABLED",
        "PIM_SCHEDULE_TIME",
        "PIM_SCHEDULE_JUSTIFICATION",
        "PIM_SCHEDULE_PLANES",
    }
    missing = expected - keys
    assert missing == set(), f"Missing PIM schedule keys in env-template.env: {missing}"


def test_config_toml_has_pim_schedule_keys():
    """config.toml [pim] section must contain all four schedule keys."""
    try:
        import tomllib  # type: ignore[import]
    except ImportError:
        import tomli as tomllib  # type: ignore[no-redef]
    with (ROOT / "config.toml").open("rb") as f:
        data = tomllib.load(f)
    pim = data.get("pim", {})
    expected = {
        "schedule_enabled",
        "schedule_time",
        "schedule_justification",
        "schedule_planes",
    }
    missing = expected - pim.keys()
    assert missing == set(), f"Missing PIM schedule keys in config.toml [pim]: {missing}"


def test_config_toml_pim_schedule_defaults():
    """config.toml [pim] schedule defaults match the spec."""
    try:
        import tomllib  # type: ignore[import]
    except ImportError:
        import tomli as tomllib  # type: ignore[no-redef]
    with (ROOT / "config.toml").open("rb") as f:
        data = tomllib.load(f)
    pim = data.get("pim", {})
    assert pim.get("schedule_enabled") is False
    assert pim.get("schedule_time") == "07:00"
    assert pim.get("schedule_justification") == "Daily scheduled PIM activation"
    assert pim.get("schedule_planes") == "both"


def test_fill_workflow_files_are_gitignored():
    """The working files the template headers tell you to fill with secrets
    MUST be gitignored — else `git add -A` between fill and delete commits
    plaintext credentials. Covers both RO and RW templates."""
    gi_lines = {
        ln.strip() for ln in (ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()
        if ln.strip() and not ln.strip().startswith("#")
    }

    def _check(tmpl: Path, pattern: str) -> None:
        text = tmpl.read_text(encoding="utf-8")
        m = re.search(pattern, text)
        assert m, f"{tmpl.name}: no `cp {tmpl.name} <file>` step documented"
        workfile = m.group(1)
        ignored = (
            workfile in gi_lines
            or workfile.endswith(".env")
            or workfile.endswith(".7z")
        )
        assert ignored, f"fill working file {workfile!r} (from {tmpl.name}) is NOT gitignored"

    _check(_TEMPLATE_RO, r"cp\s+ro-template\.env\s+(\S+)")
    _check(_TEMPLATE_RW, r"cp\s+rw-template\.env\s+(\S+)")


def test_env_template_pim_schedule_values_are_the_documented_defaults():
    """OD-3=C: the template a fresh .env is seeded from carries config.toml's defaults; .env may override."""
    try:
        import tomllib  # type: ignore[import]
    except ImportError:
        import tomli as tomllib  # type: ignore[no-redef]
    from shared.secrets import parse_env_text
    with (ROOT / "config.toml").open("rb") as f:
        pim = tomllib.load(f)["pim"]
    tpl = parse_env_text((ROOT / "env-template.env").read_text(encoding="utf-8"))
    assert tpl["PIM_SCHEDULE_TIME"] == pim["schedule_time"]
    assert tpl["PIM_SCHEDULE_JUSTIFICATION"] == pim["schedule_justification"]
    assert tpl["PIM_SCHEDULE_PLANES"] == pim["schedule_planes"]


def test_env_template_server_extra_origins_default_is_valid_and_pinned():
    """SERVER_EXTRA_ORIGINS ships populated with the loopback origins of the default port.
    Every entry must parse clean through request_guard; no wildcard or 'null' origin may be shipped."""
    from shared.request_guard import parse_extra_origins
    from shared.secrets import parse_env_text
    tpl = parse_env_text((ROOT / "env-template.env").read_text(encoding="utf-8"))
    accepted, problems = parse_extra_origins(tpl["SERVER_EXTRA_ORIGINS"])
    assert problems == [], f"SERVER_EXTRA_ORIGINS template value has problems: {problems}"
    assert accepted == (
        "http://127.0.0.1:7113",
        "http://localhost:7113",
    )
    assert "*" not in accepted and "null" not in accepted
