"""Shared configuration loader and environment helpers.

Single source of truth for AppConfig (TOML merging), getenv_required,
LEGACY_KEY_ALIASES, and ensure_secrets_loaded.
"""
from __future__ import annotations

import logging
import os
import re
import sys
import threading
from dataclasses import dataclass, field, fields as dc_fields
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional
from collections.abc import Mapping, Sequence
from typing import Literal

# Single canonical implementations — no local copies.
from shared.secrets import parse_env_text as _parse_env_text, decrypt_7z_bytes as _decrypt_7z_bytes

LOG = logging.getLogger(__name__)

try:
    import tomllib  # type: ignore[import]
except ImportError:
    import tomli as tomllib  # type: ignore[no-redef]

import tomli_w

# ── Legacy aliases (verbatim from run.py) ────────────────────────────────────
LEGACY_KEY_ALIASES: dict[str, str] = {
    "MS_TENANT_ID": "AZURE_TENANT_ID",
    "MS_TENANT_IDS": "AZURE_TENANT_IDS",
    "FALCON_CLIENT_ID": "FALCON_RO_CLIENT_ID",
    "FALCON_CLIENT_SECRET": "FALCON_RO_CLIENT_SECRET",
    "DEFENDER_CLIENT_ID": "DEFENDER_RO_CLIENT_ID",
    "DEFENDER_CLIENT_SECRET": "DEFENDER_RO_CLIENT_SECRET",
    "DEFENDER_TENANT": "DEFENDER_TENANT_ID",
    "SENTINEL_INGEST_RW_CLIENT_ID": "SENTINEL_INGEST_AUTO_RW_CLIENT_ID",
    "SENTINEL_INGEST_RW_CLIENT_SECRET": "SENTINEL_INGEST_AUTO_RW_CLIENT_SECRET",
}

KEYRING_SERVICE = "secops-forge"
KEYRING_KEYS_SENTINEL = "__keys__"
VAULT_PASSWORD_KEY = "VAULT_PASSWORD"  # ephemeral archive password — never persisted

# ── SEC-03: structural keyring/registry deny-list ────────────────────────────
# Single source of truth for "this key must never be persisted to the DPAPI
# keyring or HKCU\Environment, regardless of how a caller built its input."
# Historically this invariant was enforced only by a per-callsite dict filter
# (e.g. `{k: v for k, v in all_vars.items() if k != "VAULT_PASSWORD"}`) —
# correct today, but fragile: `_is_secret("VAULT_PASSWORD")` returns True (the
# "PASSWORD" substring), so the routing layer *would* store it if a future or
# refactored callsite ever rebuilds its var dict and forgets the filter.
# `assert_keyring_safe()` is the structural backstop — every real keyring
# write chokepoint (run.py:_keyring_set, set-host.py:_store_vars, this
# module's own keyring writes, shared.secrets._inject_ro_env) calls it FIRST,
# so a denied key is refused even when a caller's own filter is missing or
# wrong. Extend KEYRING_DENY_LIST for future ephemeral keys; never bypass this
# check at a write chokepoint.
KEYRING_DENY_LIST = frozenset({VAULT_PASSWORD_KEY})


def assert_keyring_safe(key: str) -> None:
    """Raise ValueError if *key* is on the structural keyring/registry deny-list.

    Call this immediately before any keyring.set_password / registry (setx) write,
    regardless of whether the caller already believes the key was filtered out
    upstream. See ``KEYRING_DENY_LIST`` docstring above for the defense-in-depth
    rationale (SEC-03).
    """
    if key in KEYRING_DENY_LIST:
        raise ValueError(
            f"{key} is on the structural keyring/registry deny-list (ephemeral, "
            "prompted-only) and must never be persisted -- write refused."
        )


# ── Config dataclasses ───────────────────────────────────────────────────────

@dataclass
class PollConfig:
    interval_seconds: int = 60
    min_interval_seconds: int = 30
    max_interval_seconds: int = 600


@dataclass
class HuntConfig:
    row_limit: int = 200


@dataclass
class NetBoxConfig:
    page_size: int = 100


@dataclass
class DefenderConfig:
    scope: str = "https://security.microsoft.com/.default"
    base_url: str = "https://api.security.microsoft.com/api"
    # Token audience for the MDVM / MDE Vulnerability + Score APIs. These endpoints are
    # hosted at base_url (api.security.microsoft.com) but require a token issued for the
    # LEGACY WindowsDefenderATP resource — a mismatched audience returns 403. This is a
    # DELIBERATELY different value from `scope` (which is correct for AdvancedHunting).
    # Overridable per-tenant via the DEFENDER_VULN_SCOPE env var.
    vuln_scope: str = "https://api.securitycenter.microsoft.com/.default"


@dataclass
class PimConfig:
    anti_thrash_minutes: int = 5
    recovery_hours: int = 6
    rolling_429_window_hours: int = 1
    bootstrap_role_def_id: str = "f2ef992c-3afb-46b9-b7cf-a126ee74c451"
    skip_roles: list = field(default_factory=list)
    bootstrap_propagation_seconds: int = 30
    default_justification: str = "PIM activation via automated script"
    request_delay_seconds: int = 0
    # UTC ISO-8601 timestamp of the last auto-bump (see _send_with_retry's 429
    # handling in azure-pim-requestor.py). Empty when request_delay_seconds was
    # set manually or has never been bumped. Exists so a one-time 429 spike
    # cannot silently tax every future run forever (fix-067): without a
    # timestamp there is no way to distinguish "still throttled" from
    # "throttled once, weeks ago" — the bump has no decay of its own, so main()
    # treats a bump older than recovery_hours as stale and ignores it.
    request_delay_bumped_at: str = ""
    # Daily schedule settings (disabled by default — explicit opt-in required)
    schedule_enabled: bool = False
    schedule_time: str = "07:00"
    # PIM-03: multiple daily activation windows. Empty list (the default) means
    # "not configured" -- effective_schedule_times() falls back to [schedule_time],
    # so an existing single-time deployment's config.local.toml (which has no
    # schedule_times key at all) keeps behaving identically. schedule_time itself
    # is kept in sync as schedule_times[0] on every write (see write_pim_schedule)
    # so legacy readers of the single field still see a sane value.
    schedule_times: list = field(default_factory=list)
    schedule_justification: str = "Daily scheduled PIM activation"
    schedule_planes: str = "both"


@dataclass
class HttpConfig:
    connect_timeout_seconds: int = 10
    read_timeout_seconds: int = 30
    max_retries: int = 3


@dataclass
class ProxyConfig:
    https_proxy: str = ""
    ca_bundle: str = ""


@dataclass
class AppConfig:
    poll: PollConfig = field(default_factory=PollConfig)
    hunt: HuntConfig = field(default_factory=HuntConfig)
    netbox: NetBoxConfig = field(default_factory=NetBoxConfig)
    defender: DefenderConfig = field(default_factory=DefenderConfig)
    pim: PimConfig = field(default_factory=PimConfig)
    http: HttpConfig = field(default_factory=HttpConfig)
    proxy: ProxyConfig = field(default_factory=ProxyConfig)


# ── Defaults dict (mirrors config.toml sections) ─────────────────────────────

_DEFAULTS: dict = {
    "poll": {
        "interval_seconds": 60,
        "min_interval_seconds": 30,
        "max_interval_seconds": 600,
    },
    "hunt": {"row_limit": 200},
    "netbox": {"page_size": 100},
    "defender": {
        "scope": "https://security.microsoft.com/.default",
        "base_url": "https://api.security.microsoft.com/api",
        "vuln_scope": "https://api.securitycenter.microsoft.com/.default",
    },
    "pim": {
        "anti_thrash_minutes": 5,
        "recovery_hours": 6,
        "rolling_429_window_hours": 1,
        "bootstrap_role_def_id": "f2ef992c-3afb-46b9-b7cf-a126ee74c451",
        "skip_roles": [],
        "bootstrap_propagation_seconds": 30,
        "default_justification": "PIM activation via automated script",
        "request_delay_seconds": 0,
        "request_delay_bumped_at": "",
        "schedule_enabled": False,
        "schedule_time": "07:00",
        "schedule_times": [],
        "schedule_justification": "Daily scheduled PIM activation",
        "schedule_planes": "both",
    },
    "http": {
        "connect_timeout_seconds": 10,
        "read_timeout_seconds": 30,
        "max_retries": 3,
    },
    "proxy": {"https_proxy": "", "ca_bundle": ""},
}


# ── Internal helpers ──────────────────────────────────────────────────────────

def _repo_root() -> Path:
    """shared/ sits one level below the repo root."""
    return Path(__file__).resolve().parent.parent


def _deep_merge(base: dict, overlay: dict) -> None:
    """Overlay wins on all conflicts; nested dicts are merged (not replaced)."""
    for key, val in overlay.items():
        if key in base and isinstance(base[key], dict) and isinstance(val, dict):
            base[key].update(val)
        else:
            base[key] = val


def _build(cls, data: dict):
    """Construct a dataclass from a dict, silently dropping unknown keys."""
    known = {f.name for f in dc_fields(cls)}
    return cls(**{k: v for k, v in data.items() if k in known})


def _write_defaults(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("wb") as f:
        tomli_w.dump(_DEFAULTS, f)


# ── Public API ────────────────────────────────────────────────────────────────

def _merged_raw(root: Optional[Path] = None) -> dict:
    """The defaults overlaid with config.toml then config.local.toml (unknown keys kept)."""
    if root is None:
        root = _repo_root()
    merged: dict = {k: dict(v) for k, v in _DEFAULTS.items()}
    base_file = root / "config.toml"
    if not base_file.exists():
        _write_defaults(base_file)
    else:
        with base_file.open("rb") as f:
            _deep_merge(merged, tomllib.load(f))
    local_file = root / "config.local.toml"
    if local_file.exists():
        with local_file.open("rb") as f:
            _deep_merge(merged, tomllib.load(f))
    return merged


def load(root: Optional[Path] = None) -> AppConfig:
    """Merge config.toml + config.local.toml and return AppConfig.

    - Missing config.toml: writes defaults, then continues.
    - Missing config.local.toml: ignored silently.
    - Unknown TOML keys are dropped; partial sections are allowed.
    """
    merged = _merged_raw(root)
    return AppConfig(
        poll=_build(PollConfig, merged["poll"]),
        hunt=_build(HuntConfig, merged["hunt"]),
        netbox=_build(NetBoxConfig, merged["netbox"]),
        defender=_build(DefenderConfig, merged["defender"]),
        pim=_build(PimConfig, merged["pim"]),
        http=_build(HttpConfig, merged["http"]),
        proxy=_build(ProxyConfig, merged["proxy"]),
    )


# ── [mail] sender profiles ────────────────────────────────────────────────────

_MAIL_MODES = ("auto", "app", "user")
_MAIL_KEYS = {"default_sender", "max_recipients", "senders"}
_PROFILE_KEYS = {"mode", "mailbox", "mailboxes", "auth_username"}


@dataclass(frozen=True)
class SenderProfile:
    name: str
    mode: str = "auto"  # "auto" | "app" | "user"
    mailbox: str = ""
    mailboxes: tuple = ()
    auth_username: str = ""


@dataclass(frozen=True)
class MailConfig:
    default_sender: str = "default"
    max_recipients: int = 25
    senders: Mapping[str, SenderProfile] = field(default_factory=dict)


def _mail_err(cause: str, fix: str) -> ValueError:
    return ValueError(f"mail config invalid: {cause}. Fix: {fix}")


def _show(v) -> str:
    """Bounded, single-line echo of a user-supplied value (repr escapes newlines)."""
    t = repr(v)
    return t if len(t) <= 40 else t[:39] + "…"


def load_mail_config(raw: Optional[Mapping]) -> MailConfig:
    """Validate the [mail] table (own keys, fail loud; _build drops unknowns)."""
    raw = raw or {}
    if not isinstance(raw, Mapping):
        raise _mail_err("[mail] is not a table", "make [mail] a TOML table")
    extra = sorted(set(raw) - _MAIL_KEYS, key=str)
    if extra:
        raise _mail_err(f"unknown key {_show(extra[0])}", "use default_sender, max_recipients or senders")
    maxr = raw.get("max_recipients", 25)
    if isinstance(maxr, bool) or not isinstance(maxr, int) or not 1 <= maxr <= 500:
        raise _mail_err("max_recipients must be an integer from 1 to 500", "set max_recipients within 1..500")
    rs = raw.get("senders", {})
    if not isinstance(rs, Mapping):
        raise _mail_err("senders is not a table", "define profiles as [mail.senders.<name>]")
    senders: dict = {}
    for name, p in rs.items():
        if not isinstance(p, Mapping):
            raise _mail_err(f"sender {_show(name)} is not a table", "define it as [mail.senders.<name>]")
        bad = sorted(set(p) - _PROFILE_KEYS, key=str)
        if bad:
            raise _mail_err(f"sender {_show(name)} has unknown key {_show(bad[0])}",
                            "use mode, mailbox, mailboxes or auth_username")
        mode = p.get("mode", "auto")
        if mode == "service_account":
            raise _mail_err("mode service_account is not supported (the sender is the signed-in user)",
                            "use mode user, app or auto")
        if mode not in _MAIL_MODES:
            raise _mail_err(f"sender {_show(name)} has unknown mode {_show(mode)}", "use mode user, app or auto")
        boxes = p.get("mailboxes", ())
        if isinstance(boxes, str) or not isinstance(boxes, (list, tuple)):
            raise _mail_err(f"sender {_show(name)} mailboxes is not a list", "write mailboxes as a TOML array")
        senders[name] = SenderProfile(
            name=name, mode=mode, mailbox=str(p.get("mailbox", "")),
            mailboxes=tuple(str(b) for b in boxes), auth_username=str(p.get("auth_username", "")),
        )
    default = raw.get("default_sender", "default")
    if not senders:
        # Absent/empty profiles = today's behaviour: mailbox name from the environment only.
        senders["default"] = SenderProfile(name="default", mailbox=os.environ.get("MAIL_SENDER_UPN", ""))
    if not isinstance(default, str) or default not in senders:
        raise _mail_err(f"default_sender {_show(default)} has no profile", "name an existing [mail.senders.<name>]")
    return MailConfig(default_sender=default, max_recipients=maxr, senders=senders)


def load_mail_config_from_files(root: Optional[Path] = None) -> MailConfig:
    """The ``[mail]`` table of the same config.toml + config.local.toml merge ``load()`` uses, validated."""
    return load_mail_config(_merged_raw(root).get("mail"))


def write_pim_request_delay(seconds: int, root: Optional[Path] = None) -> bool:
    """Persist request_delay_seconds to config.local.toml atomically.

    Reads the existing local config (if any), sets ``[pim] request_delay_seconds``
    and ``request_delay_bumped_at`` (UTC ISO-8601, now), and writes back via
    tmp + os.replace so no partial write is ever visible.

    The timestamp exists so a one-time 429 spike cannot silently tax every
    future run forever (fix-067) — main() in azure-pim-requestor.py treats a
    bump older than PimConfig.recovery_hours as stale and falls back to 0
    rather than trusting an indefinitely-persisted value.

    Returns True on success, False on any I/O error (caller logs the outcome).
    """
    if root is None:
        root = _repo_root()
    local_file = root / "config.local.toml"
    try:
        if local_file.exists():
            with local_file.open("rb") as f:
                data: dict = tomllib.load(f)
        else:
            data = {}
        pim_section = data.setdefault("pim", {})
        pim_section["request_delay_seconds"] = seconds
        pim_section["request_delay_bumped_at"] = datetime.now(timezone.utc).isoformat()
        tmp = local_file.with_name(local_file.name + ".tmp")
        with tmp.open("wb") as f:
            tomli_w.dump(data, f)
        os.replace(tmp, local_file)
        return True
    except Exception as exc:  # noqa: BLE001
        LOG.warning("write_pim_request_delay: could not persist to %s: %s", local_file, exc)
        return False


def write_pim_schedule(
    enabled: bool,
    time: str,
    justification: str,
    planes: str,
    times: Optional[list] = None,
    root: Optional[Path] = None,
) -> bool:
    """Persist PIM schedule settings to config.local.toml atomically.

    Reads the existing local config (if any), sets ``[pim] schedule_*`` keys,
    and writes back via tmp + os.replace so no partial write is ever visible.
    Time format validation is the caller's responsibility (API layer).

    ``times`` (PIM-03, optional): a list of HH:MM strings for multiple daily
    activation windows. When provided (non-empty), ``schedule_times`` is
    persisted and ``schedule_time`` is kept in sync as ``times[0]`` so legacy
    single-time readers still see a sane value. When omitted/empty, only the
    legacy ``schedule_time`` key is written and any existing ``schedule_times``
    entry is left untouched -- a caller that never learned about multi-time
    scheduling cannot accidentally blank out a config another caller set.

    Returns True on success, False on any I/O error (caller logs the outcome).
    """
    if root is None:
        root = _repo_root()
    local_file = root / "config.local.toml"
    try:
        if local_file.exists():
            with local_file.open("rb") as f:
                data: dict = tomllib.load(f)
        else:
            data = {}
        pim = data.setdefault("pim", {})
        pim["schedule_enabled"] = enabled
        pim["schedule_justification"] = justification
        pim["schedule_planes"] = planes
        if times:
            pim["schedule_times"] = list(times)
            pim["schedule_time"] = times[0]
        else:
            pim["schedule_time"] = time
        tmp = local_file.with_name(local_file.name + ".tmp")
        with tmp.open("wb") as f:
            tomli_w.dump(data, f)
        os.replace(tmp, local_file)
        return True
    except Exception as exc:  # noqa: BLE001
        LOG.warning("write_pim_schedule: could not persist to %s: %s", local_file, exc)
        return False


def effective_schedule_times(pim: "PimConfig") -> list:
    """Return the effective list of daily activation times for ``pim``.

    PIM-03: ``schedule_times`` (multi-time) wins when non-empty; otherwise
    falls back to the single legacy ``schedule_time`` -- so a config.local.toml
    written before PIM-03 (no ``schedule_times`` key -> defaults to ``[]``)
    keeps behaving exactly as a single-time schedule.
    """
    return list(pim.schedule_times) if pim.schedule_times else [pim.schedule_time]


def pim_schedule_probe_values(root: Optional[Path] = None) -> dict:
    """Justification and planes for scripts/run-pim-scheduled.ps1, in one testable place.

    Loads the plaintext config first (bootstrap), so PIM_SCHEDULE_* in .env apply. Precedence
    (OD-13 = B): an explicit [pim] value in config.local.toml (written by the FORGE PIM page)
    > os.environ (.env / shell) > config.toml > code default.
    """
    if root is None:
        root = _repo_root()
    bootstrap()
    c = load(root)
    local: dict = {}
    try:
        with (root / "config.local.toml").open("rb") as f:
            local = tomllib.load(f).get("pim", {}) or {}
    except (OSError, tomllib.TOMLDecodeError):
        local = {}

    def pick(env_key: str, local_key: str, fallback: str) -> str:
        explicit = local.get(local_key)
        if isinstance(explicit, str) and explicit.strip():
            return explicit
        return os.environ.get(env_key) or fallback

    return {
        "justification": pick("PIM_SCHEDULE_JUSTIFICATION", "schedule_justification", c.pim.schedule_justification),
        "planes": pick("PIM_SCHEDULE_PLANES", "schedule_planes", c.pim.schedule_planes),
    }


# ── PIM operator settings (web app) ──────────────────────────────────────────
#
# Per-operator runtime state for the SECOPS FORGE PIM view: which roles are
# tagged for the 4-hour IR activation, which are excluded (shown-but-locked),
# per-role duration overrides, and the rapid-activation durations. Stored next
# to the MSAL token cache (NOT in the repo), atomic write. Never holds secrets.
#
# Precedence (highest wins): browser-saved file > .env/TOML seed > code default.
#

_PIM_SETTINGS_DEFAULTS: dict = {
    "ir_roles": [],              # role keys tagged IR (set from the browser)
    "excluded_roles": [],        # role keys excluded (set from the browser)
    "ir_role_names": [],         # display-name seeds from PIM_IR_ROLES (read-only)
    "excluded_role_names": [],   # display-name seeds from PIM_EXCLUDED_ROLES (read-only)
    "per_role_durations": {},    # {role_key: hours}
    "default_duration_hours": 0,  # 0 => activate each role at its policy max
    "ir_duration_hours": 4,
    "default_justification": "Security Operations daily tasks",
    "request_entra": True,       # enable Entra directory-role activation (CLI + FORGE)
    "request_arm": True,         # enable ARM resource-role activation (CLI + FORGE)
}

# Keys the browser is allowed to persist (env-only seed lists are excluded).
_PIM_WRITABLE_KEYS = frozenset({
    "ir_roles", "excluded_roles", "per_role_durations",
    "default_duration_hours", "ir_duration_hours", "default_justification",
    "request_entra", "request_arm",
})


def pim_settings_path() -> Path:
    base = Path(os.environ.get("USERPROFILE", str(Path.home())))
    return base / ".secops-forge" / "pim-settings.json"


def _csv_env(name: str) -> list[str]:
    raw = os.environ.get(name, "")
    return [p.strip() for p in raw.split(",") if p.strip()]


def _int_env(name: str) -> Optional[int]:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return None
    try:
        return int(float(raw))
    except ValueError:
        return None


def _bool_env(name: str, default: bool = True) -> bool:
    """Parse a boolean env var.  Absent/empty -> ``default``.

    False values (case-insensitive): ``0``, ``false``, ``no``, ``off``.
    Any other non-empty value is truthy.
    """
    raw = os.environ.get(name, "").strip().lower()
    if not raw:
        return default
    return raw not in ("0", "false", "no", "off")


def load_pim_settings(cfg: Optional[AppConfig] = None) -> dict:
    """Return effective PIM settings: defaults < env seed < browser-saved file."""
    import json
    settings: dict = {
        "ir_roles": [],
        "excluded_roles": [],
        "ir_role_names": _csv_env("PIM_IR_ROLES"),
        "excluded_role_names": _csv_env("PIM_EXCLUDED_ROLES"),
        "per_role_durations": {},
        "default_duration_hours": _int_env("PIM_DEFAULT_DURATION_HOURS")
        if _int_env("PIM_DEFAULT_DURATION_HOURS") is not None
        else _PIM_SETTINGS_DEFAULTS["default_duration_hours"],
        "ir_duration_hours": _int_env("PIM_IR_DURATION_HOURS")
        if _int_env("PIM_IR_DURATION_HOURS") is not None
        else _PIM_SETTINGS_DEFAULTS["ir_duration_hours"],
        "default_justification": (os.environ.get("PIM_DEFAULT_JUSTIFICATION") or "").strip()
        or _PIM_SETTINGS_DEFAULTS["default_justification"],
        # Plane toggles: seeded from env; browser-saved file wins when present.
        # Shared contract: GUI writes file (PUT /settings), CLI reads env directly.
        "request_entra": _bool_env("PIM_REQUEST_ENTRA", default=True),
        "request_arm": _bool_env("PIM_REQUEST_ARM", default=True),
    }
    path = pim_settings_path()
    if path.exists():
        try:
            file_data = json.loads(path.read_text(encoding="utf-8"))
            for k in _PIM_WRITABLE_KEYS:
                if k in file_data:  # file (browser) wins where present
                    settings[k] = file_data[k]
        except (OSError, ValueError):
            LOG.warning("pim-settings.json unreadable — using env/defaults")
    return settings


def save_pim_settings(body: dict, cfg: Optional[AppConfig] = None) -> dict:
    """Merge browser-supplied settings onto the file and persist atomically.

    Only whitelisted keys are written; env-only seed lists are never persisted.
    Returns the effective settings (post-merge) via load_pim_settings.
    """
    import json
    path = pim_settings_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    current: dict = {}
    if path.exists():
        try:
            current = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            current = {}
    for k, v in body.items():
        if k in _PIM_WRITABLE_KEYS:
            current[k] = v
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(current, indent=2), encoding="utf-8")
    os.replace(tmp, path)
    return load_pim_settings(cfg)


def get_falcon_base_url() -> str:
    """Return the FalconPy base_url value: FALCON_CLOUD env var, defaulting to 'us-1'.

    CS_BASE_URL was retired in the 2026-06 env-var refactor (commit 7b962fd).
    This helper is the single authoritative reader so future changes need only
    one update.
    """
    return os.environ.get("FALCON_CLOUD", "us-1")


_FALCONPY_CLOUD_KEYWORDS = {"us-1": "us1", "us-2": "us2", "eu-1": "eu1", "us-gov-1": "usgov1"}

def falconpy_base_url(cloud: str) -> str:
    """Translate this repo's hyphenated FALCON_CLOUD convention to FalconPy's
    own accepted base_url keyword, which FalconPy resolves internally to the
    correct real hostname per region -- including us-1's un-prefixed
    api.crowdstrike.com (the only region with no subdomain) and GovCloud's
    non-standard domain. An unrecognized cloud value passes through unchanged
    so an already-valid raw URL or unknown code isn't silently mangled.
    """
    return _FALCONPY_CLOUD_KEYWORDS.get(cloud, cloud)


def getenv_required(name: str, *fallbacks: str) -> str:
    """Return the first non-empty value among name and fallbacks.

    Calls sys.exit() with an actionable message if all are absent or empty.
    Single canonical implementation — replaces all local copies in scripts.
    """
    val = os.environ.get(name, "")
    if val:
        return val
    for fb in fallbacks:
        val = os.environ.get(fb, "")
        if val:
            return val
    all_names = [name] + list(fallbacks)
    names_str = " or ".join(repr(n) for n in all_names)
    sys.exit(
        f"[config] Required environment variable {names_str} is not set.\n"
        "Set it in your .env file and run: .\\run.ps1"
    )


def resolve_app_credentials(prefixes: list[str]) -> tuple[str, str]:
    """Resolve an OAuth (client_id, client_secret) pair atomically.

    Tries each prefix in order; returns the pair from the FIRST prefix where
    BOTH {prefix}_CLIENT_ID and {prefix}_CLIENT_SECRET are present and non-empty.
    The pair is resolved as a unit — a partially-populated prefix (id set,
    secret blank) is skipped, never mixed with another prefix's value. Emits a
    least-privilege-degradation WARNING when the resolved prefix ends in '_RW'
    (a read path using write-scoped credentials). Calls sys.exit if no prefix
    yields a complete pair.
    """
    for prefix in prefixes:
        client_id = os.environ.get(f"{prefix}_CLIENT_ID", "")
        client_secret = os.environ.get(f"{prefix}_CLIENT_SECRET", "")
        if client_id and client_secret:
            if prefix.endswith("_RW"):
                LOG.warning(
                    "least-privilege degraded: using %s (write-scoped) credentials "
                    "for a read-only operation - no read-only counterpart available.",
                    prefix,
                )
            return client_id, client_secret
    wanted = " or ".join(f"{p}_CLIENT_ID + {p}_CLIENT_SECRET" for p in prefixes)
    sys.exit(
        f"[config] No complete credential pair found. Set one of: {wanted}\n"
        "Then run: .\\run.ps1"
    )


def load_tunables(root: Optional[Path] = None, *, _injected: Optional[set] = None) -> int:
    """Load plaintext .env tunables into os.environ, only-if-blank (tier 2).

    Operator-tunable, non-secret values live in a gitignored plaintext `.env`.
    A value is set only when the variable is not already present, so an explicit
    shell/CLI value still wins for tunables. Vault keys (tier 1) are loaded
    separately by ensure_secrets_loaded and override os.environ. Returns the
    count newly set; a missing .env is a silent no-op. An empty-valued line
    (KEY=) is dropped by the parser, so a repeat call returns 0. ``_injected``,
    when given, receives every name this call set.
    """
    if root is None:
        root = _repo_root()
    env_file = root / ".env"
    if not env_file.exists():
        return 0
    try:
        text = env_file.read_text(encoding="utf-8")
    except OSError:
        return 0
    loaded = 0
    for key, value in _parse_env_text(text).items():
        if key and not os.environ.get(key):
            os.environ[key] = value
            loaded += 1
            if _injected is not None:
                _injected.add(key)
    return loaded


# Bootstrap-identity plain-config file (operator-configurable, gitignored). Carries the
# NON-SECRET Azure app/tenant identity that the FORGE server + PIM CLI need BEFORE any RO
# unlock — so the "Sign in with Microsoft" chip works on a cold copied dist folder that never
# ran run.ps1's `setx`.
BOOTSTRAP_IDENTITY_FILE = "app-packager.env"


def _is_bootstrap_identity_key(name: str) -> bool:
    """True iff *name* is a NON-SECRET Azure identity value safe to ship in plain config.

    Fail-closed allowlist: only public identifiers (client/tenant/workspace GUIDs and the
    PIM tenant matchers) qualify. Anything secret-shaped (``SECRET``/``API_KEY``/``PASSWORD``,
    incl. ``_CLIENT_SECRET``) is refused outright so an operator who pastes a credential into
    the plaintext file can never ship it cleartext. Client IDs are public by OAuth design;
    tenant/workspace GUIDs are identifiers, not credentials (the Option-A trust call).
    """
    upper = name.upper()
    if "SECRET" in upper or "API_KEY" in upper or "PASSWORD" in upper:
        return False
    return (
        upper.endswith("_CLIENT_ID")
        or upper.endswith("_TENANT_ID")
        or upper.endswith("_TENANT_IDS")
        or upper.endswith("_WORKSPACE_ID")
        or "_TENANT_ID_MATCHER_" in upper
    )


def load_bootstrap_identity(root: Optional[Path] = None, *, _injected: Optional[set] = None) -> int:
    """Load NON-SECRET Azure bootstrap identity from ``app-packager.env`` (only-if-blank).

    Lower-precedence than both the vault (tier 1) and the ``.env`` tunables — it only fills a
    value that is otherwise blank, so a later RO unlock (or an explicit shell value) always
    wins with the bundle's value (expected to match). Reads from ``_repo_root()`` which resolves to the copied
    ``toolkit\\`` dir on a dist folder and ``sys._MEIPASS`` under the onefile build, so the
    file ships and loads in every distribution shape.

    Fail-closed: a line whose key is NOT on the ``_is_bootstrap_identity_key`` allowlist is
    dropped with a stderr warning and NEVER injected — the plaintext file must not become a
    channel for shipping secrets in the clear. Returns the count newly set; a missing file is
    a silent no-op. Never raises.
    """
    if root is None:
        root = _repo_root()
    try:
        env_file = root / BOOTSTRAP_IDENTITY_FILE
        if not env_file.exists():
            return 0
        text = env_file.read_text(encoding="utf-8")
    except OSError:
        return 0
    loaded = 0
    for key, value in _parse_env_text(text).items():
        if not key or not value:
            continue
        if key.upper().startswith("ARM_"):
            continue  # packaging pointers read by installer/package.ps1; never runtime config (OD-9=B)
        if not _is_bootstrap_identity_key(key):
            print(
                f"[config] Refusing to load '{key}' from {BOOTSTRAP_IDENTITY_FILE}: not a "
                "non-secret identity key. Put credentials in secrets-ro.7z / secrets-rw.7z, "
                "never in this plaintext file.",
                file=sys.stderr,
            )
            continue
        if not os.environ.get(key):
            os.environ[key] = value
            loaded += 1
            if _injected is not None:
                _injected.add(key)
    return loaded


# Names that bootstrap() itself put into os.environ in THIS process. The CRIT-01 short-circuit in
# _ensure_secrets_loaded_sync treats any non-empty RO-shaped key as "the parent already unlocked
# RO"; a key injected from a plaintext file is not an unlock and must not count. Recorded from the
# loaders' own writes (never by diffing os.environ, which another thread may be writing).
_BOOTSTRAP_INJECTED: set[str] = set()
_BOOTSTRAP_LOCK = threading.Lock()


def _dotenv_root() -> Path:
    """Directory holding the plaintext .env and app-packager.env.

    A seam: tests/conftest.py points it at an empty directory so no test ever reads the
    operator's live files; production resolves to the repo (or toolkit) root.
    """
    return _repo_root()


def bootstrap(root: Optional[Path] = None) -> int:
    """Fill os.environ from the plaintext config files, only-if-blank. Idempotent; never raises.

    Order: ``.env`` tunables (load_tunables) first, then ``app-packager.env`` identity
    (load_bootstrap_identity), so a tunable beats an identity value for the same key and both
    lose to an explicit shell value and to the vault tiers. Needs neither getpass nor the
    keyring, so non-interactive entry points (query_runner) call it without
    ensure_secrets_loaded. Returns the count of variables newly set. A file that cannot be read
    or decoded is skipped with a one-line warning naming the exception TYPE only (a decode
    error's message contains the offending bytes).
    """
    if root is None:
        root = _dotenv_root()
    loaded = 0
    with _BOOTSTRAP_LOCK:
        for loader in (load_tunables, load_bootstrap_identity):
            names: set[str] = set()
            try:
                loaded += loader(root, _injected=names)
            except Exception as exc:  # noqa: BLE001 - startup must never be blocked by a config file
                LOG.warning(
                    "bootstrap: %s skipped: %s. Fix: re-save the file as UTF-8 and check its permissions.",
                    loader.__name__, type(exc).__name__,
                )
            _BOOTSTRAP_INJECTED.update(names)
    return loaded


def restore_identity(root: Optional[Path] = None) -> int:
    """Re-inject ONLY the allowlisted NON-SECRET identity from ``app-packager.env`` (only-if-blank).

    For after an RO lock popped identity keys (OD-15). Unlike bootstrap() it does not re-read
    ``.env`` (load_tunables has no allowlist, so it would put a credential that sits in ``.env``
    straight back and undo the lock). Names written are recorded in ``_BOOTSTRAP_INJECTED`` under
    the same lock bootstrap() takes. Never raises; returns the count newly set.
    """
    if root is None:
        root = _dotenv_root()
    names: set[str] = set()
    with _BOOTSTRAP_LOCK:
        try:
            loaded = load_bootstrap_identity(root, _injected=names)
        except Exception as exc:  # noqa: BLE001 - never block a lock path on a config file
            LOG.warning("restore_identity skipped: %s. Fix: re-save app-packager.env as UTF-8.",
                        type(exc).__name__)
            loaded = 0
        _BOOTSTRAP_INJECTED.update(names)
    return loaded


async def ensure_secrets_loaded() -> None:
    """Load secrets from keyring into os.environ; decrypt .env.7z if keyring cold.

    On first run (no keyring sentinel): finds .env.7z, prompts for
    VAULT_PASSWORD env var or interactive getpass, decrypts, loads into
    keyring + os.environ. Retries interactive prompt up to 3 times.
    On subsequent runs: loads existing keyring entries into os.environ.
    Safe to call multiple times — idempotent.
    """
    # Plaintext config FIRST: .env tunables (REQUESTS_CA_BUNDLE, HTTPS_PROXY, ...) must be in
    # os.environ before tls_bootstrap reads them, and before the vault tiers override anything.
    # Idempotent and never raises, so every caller (scripts, run_script, addons.cli) gets it here.
    bootstrap()

    # Deferred import: shared/tls_bootstrap.py imports AppConfig from this module,
    # so a module-top import here would create a circular import. Deferring until
    # ensure_secrets_loaded() actually runs (well after shared.config has finished
    # initializing) avoids the cycle. This is the universal call site covering every
    # subprocess-spawned script that calls ensure_secrets_loaded() as the first line
    # of its own main().
    from .tls_bootstrap import apply as _tls_apply
    _tls_apply()

    import asyncio
    loop = asyncio.get_running_loop()
    await loop.run_in_executor(None, _ensure_secrets_loaded_sync)


def _is_ro_shaped_key(name: str) -> bool:
    """True iff *name* follows the RO credential naming convention (``_RO_`` substring).

    Mirrors ``shared.secrets.is_auto_rw``'s substring-match style. Used only to detect
    stale RO residue sitting in the keyring from a pre-v2-upgrade host -- never to
    gate what gets *written* to the keyring (RO is memory-only and never writes there).
    """
    return "_RO_" in name.upper()


# RO-shaped names that ride the RO bundle but are settings, not credentials: their presence
# in os.environ never proves a live unlock (a planted shell value would otherwise skip it).
NON_CREDENTIAL_RO_KEYS = frozenset({"MAIL_RO_ALLOWED_DOMAINS"})

_ALLOWED_DOMAINS_KEY = "MAIL_RO_ALLOWED_DOMAINS"
_NO_MAILBOX = "mail send failed: no sender mailbox is configured. Fix: set MAIL_SENDER_UPN"


def effective_allowed_domains(env: Mapping, ro_injected_keys: Sequence[str]) -> frozenset:
    """Extra recipient domains, counted ONLY when the RO unlock injected the key (else EMPTY).

    Plain shell, .env, config.toml, config.local.toml and a locked RO session all give
    an empty set, so the list cannot be edited after packaging.
    """
    try:  # a str is not a key list (it would be a substring test); None / junk grant nothing
        injected = frozenset(() if isinstance(ro_injected_keys, (str, bytes)) else (ro_injected_keys or ()))
    except TypeError:
        return frozenset()
    if _ALLOWED_DOMAINS_KEY not in injected:
        return frozenset()
    raw = env.get(_ALLOWED_DOMAINS_KEY) or ""
    return frozenset(d for d in (p.strip().lower() for p in str(raw).split(",")) if d)


def domain_of(address) -> str:
    """Lowercased domain of ``user@domain``; "" unless one '@' with both sides, ASCII only (U+212A lowers to 'k')."""
    text = str(address or "").strip()
    if not text.isascii():
        return ""
    parts = text.lower().split("@")
    return parts[1].strip() if len(parts) == 2 and parts[0].strip() and parts[1].strip() else ""


def permitted_recipient_domains(sender_mailbox, allowed: frozenset) -> frozenset:
    """The sender's own domain plus the allowlist; no sender mailbox raises the one-line error."""
    own = domain_of(sender_mailbox)
    if not own:
        raise ValueError(_NO_MAILBOX)
    return frozenset({own}) | frozenset(allowed)


def recipient_permitted(address, permitted: frozenset) -> bool:
    """Exact (case-insensitive) domain match: subdomains and look-alikes are NOT permitted."""
    domain = domain_of(address)
    return bool(domain) and domain in permitted


def _ensure_secrets_loaded_sync() -> None:
    try:
        import keyring as _kr
    except ImportError:
        return

    from shared import secrets as _secrets

    env_path = _find_env_file()

    # RO bundle takes priority and is ALWAYS re-verified live via unlock_ro_via_web() —
    # checked BEFORE the keyring warm path below, never served from a cached keyring
    # entry. RO no longer ever writes to the keyring (v1 obfuscation is retired; v2/group
    # unlock is memory-only), so any RO-shaped key still sitting in the keyring from a
    # pre-upgrade host is stale residue — the keyring warm path must never let it stand
    # in for a live Key-Vault/group re-authentication.
    if env_path is not None and env_path.name == _secrets.RO_BUNDLE:
        # Env-inheritance short-circuit (CRIT-01): a subprocess spawned by the FORGE
        # server (api/actions.py:_run()) inherits the parent's os.environ in full. If
        # RO-shaped credentials are already present and non-empty there, the parent
        # has already done a live unlock_ro_via_web() -- re-authenticating here would
        # otherwise block on getpass() reading the child's inherited, unattended
        # console stdin (root cause of the 240s Action-Registry hang). Safe because
        # lock_ro() actively os.environ.pop()s every RO-injected key on lock/idle
        # expiry, so a present RO-shaped key here is always a LIVE signal, never
        # stale residue.
        # A key bootstrap() itself injected in THIS process (e.g. an RO-shaped client id from
        # app-packager.env) is NOT proof the parent unlocked RO: ignore those names here.
        already_unlocked = any(
            _is_ro_shaped_key(k) and v and k not in _BOOTSTRAP_INJECTED and k not in NON_CREDENTIAL_RO_KEYS
            for k, v in os.environ.items()
        )
        if already_unlocked:
            return  # parent process already injected valid RO creds; nothing to do

        import asyncio

        cfg_obj = load(_repo_root())
        try:
            asyncio.run(_secrets.unlock_ro_via_web(_secrets._resolve_secrets_dir(require_ro_pair=True), cfg_obj))
        except Exception as exc:
            if "interactive session" in str(exc):
                # Headless/scheduled caller (KPI pollers, IR scripts, investigations) --
                # RO deliberately has no keyring-persisted equivalent of its own (that
                # would defeat the memory-only invariant for the higher-volume tier).
                # AUTO_RW is the sanctioned unattended-credential path; fall back to it
                # rather than leaving the caller with nothing.
                print(
                    f"[config] RO unlock requires an interactive session; falling back "
                    f"to AUTO_RW keyring credentials: {exc}",
                    file=sys.stderr,
                )
                try:
                    asyncio.run(_secrets.load_auto_rw(_repo_root()))
                except Exception as auto_exc:
                    print(f"[config] AUTO_RW fallback also failed: {auto_exc}", file=sys.stderr)
            else:
                print(f"[config] RO unlock failed: {exc}", file=sys.stderr)
        return  # unlock_ro_via_web() / load_auto_rw() populate os.environ directly.

    try:
        existing_keys_str = _kr.get_password(KEYRING_SERVICE, KEYRING_KEYS_SENTINEL) or ""
    except _kr.errors.NoKeyringError:
        existing_keys_str = ""  # no OS keyring (headless Linux): exported variables are the source
    existing_keys = [k for k in existing_keys_str.split(",") if k and k != KEYRING_KEYS_SENTINEL]

    if existing_keys:
        from shared.secrets import is_auto_rw as _is_auto_rw

        ro_bundle_present = (_repo_root() / _secrets.RO_BUNDLE).exists()
        ro_residue = [k for k in existing_keys if _is_ro_shaped_key(k)]
        if ro_residue and not ro_bundle_present:
            # RO is memory-only and re-authenticated on every load (see the branch
            # above) -- these keys can only be here from a pre-upgrade host's legacy
            # keyring writes. Loading them here would silently downgrade "re-auth
            # every time" to "keyring warm-load, zero auth". Refuse just the RO-shaped
            # keys; other tiers (plain config, AUTO_RW-excluded) still warm-load.
            print(
                f"[config] Keyring holds RO-shaped residue ({', '.join(ro_residue)}) "
                f"but no {_secrets.RO_BUNDLE} is present to re-authenticate against -- "
                "refusing to warm-load it. Re-arm a bundle or purge the keyring entry.",
                file=sys.stderr,
            )
        for key in existing_keys:
            if key == VAULT_PASSWORD_KEY:
                continue
            if _is_auto_rw(key):
                continue  # AUTO_RW excluded from ambient warm-load — use load_auto_rw()
            if key in ro_residue and not ro_bundle_present:
                continue  # fail-closed: see warning above
            val = _kr.get_password(KEYRING_SERVICE, key)
            if val:
                os.environ[key] = val  # tier 1 is authoritative — override stale env
        return

    # No RO bundle — legacy monolithic .env.7z vault (pre-dates the RO/RW split); this
    # tier still legitimately persists to the keyring.
    if env_path is None:
        return
    else:
        text = _decrypt_env(env_path)
    if text is None:
        print("[config] Vault decrypt failed — secrets not loaded.", file=sys.stderr)
        return

    all_vars = _parse_env_text(text)

    from shared.secrets import is_auto_rw as _is_auto_rw
    for key, value in all_vars.items():
        if key == VAULT_PASSWORD_KEY:
            continue
        if not _is_auto_rw(key):
            os.environ[key] = value  # RO + plain config: inject into env
        # Store ALL non-VAULT_PASSWORD keys (incl. AUTO_RW) in the keyring so
        # load_auto_rw() can retrieve them later; AUTO_RW just doesn't go to env.
        try:
            assert_keyring_safe(key)  # SEC-03 structural backstop (belt-and-suspenders with the `continue` above)
            _kr.set_password(KEYRING_SERVICE, key, value)
        except Exception as exc:
            LOG.warning("Could not persist key %r to keyring: %s", key, exc)

    sentinel_value = ",".join(k for k in all_vars.keys() if k != VAULT_PASSWORD_KEY)
    try:
        _kr.set_password(KEYRING_SERVICE, KEYRING_KEYS_SENTINEL, sentinel_value)
    except Exception as exc:
        LOG.warning("Could not persist keyring keys sentinel: %s", exc)


def _find_env_file() -> Optional[Path]:
    # Prefer the RO bundle (zero-touch, no VAULT_PASSWORD prompt) when present.
    # Resolved via the layered resolver (D-04..D-06) so the RO bundle stays
    # co-located with its key artifact -- never a naive _repo_root() anchor.
    from shared import secrets as _secrets
    ro = _secrets._resolve_secrets_dir(require_ro_pair=True) / _secrets.RO_BUNDLE
    if ro.exists():
        return ro
    # Legacy monolithic .env.7z vault stays anchored to the repo root (not
    # part of the RO-pair resolver chain -- pre-dates the RO/RW split).
    p = _repo_root() / ".env.7z"
    return p if p.exists() else None


def _decrypt_env(path: Path) -> Optional[str]:
    if path.suffix != ".7z":
        print(f"[config] Expected a .env.7z archive, got: {path.name}", file=sys.stderr)
        return None

    import getpass

    vault_password = os.environ.get(VAULT_PASSWORD_KEY, "")
    interactive_attempts = 3 if not vault_password else 0

    for attempt in range(max(1, interactive_attempts)):
        if not vault_password and interactive_attempts > 0:
            try:
                vault_password = getpass.getpass(
                    f"Password for {path.name} (attempt {attempt + 1}/{interactive_attempts}): "
                )
            except (KeyboardInterrupt, EOFError):
                return None
        if not vault_password:
            print("[config] Password cannot be empty.", file=sys.stderr)
            vault_password = ""
            continue

        try:
            return _decrypt_7z_bytes(path.read_bytes(), vault_password, label=path.name)
        except (ImportError, ValueError) as exc:
            print(f"[config] {exc}", file=sys.stderr)
            return None
        except Exception:
            vault_password = ""
            if attempt < interactive_attempts - 1:
                print("[config] Wrong password — try again.", file=sys.stderr)

    print("[config] Failed to decrypt vault after all attempts.", file=sys.stderr)
    return None


# _parse_env_text is imported from shared.secrets (single canonical copy).


# ---------------------------------------------------------------------------
# Tenant helpers (spec 7.1 / 7.2): one parser for tenant id lists + name map.
# ---------------------------------------------------------------------------

TENANT_UUID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
    re.IGNORECASE,
)

PLACEHOLDER_VALUES = frozenset({
    "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx",
    "12345678-1234-1234-1234-123456789abc",
    "00000000-0000-0000-0000-000000000000",
    "guid-here",
    "tenant-a-guid",
    "tenant-b-guid",
})


def is_placeholder_value(value: Optional[str]) -> bool:
    """Return True if value is a documented template/test placeholder."""
    if not value:
        return False
    return value.strip().lower() in PLACEHOLDER_VALUES


def tenant_ids(
    env: Mapping[str, str],
    scope: "str | Sequence[str | None] | None" = None,
    *,
    list_key: "str | None" = "AZURE_TENANT_IDS",
    single_keys: "tuple[str, ...]" = ("DEFENDER_TENANT_ID", "AZURE_TENANT_ID"),
    dedupe: Literal["exact", "casefold"] = "exact",
) -> list[str]:
    """Tenant id candidates: scope > env[list_key] > first non-blank env[single_keys].

    Values split on commas, semicolons and whitespace; blanks dropped; order
    preserved; duplicates removed (``casefold`` keeps the first spelling). No
    validation happens here -- callers keep their own UUID/placeholder checks.
    """
    def _blank(v: Optional[str]) -> bool:
        return not (v or "").strip()

    values: list[str] = []
    if isinstance(scope, str):
        scope_values: list = [scope]
    elif scope is None:
        scope_values = []
    else:
        scope_values = list(scope)
    if any(not _blank(v) for v in scope_values):
        values = [v for v in scope_values if v]
    elif list_key is not None and not _blank(env.get(list_key)):
        values = [env[list_key]]
    else:
        for key in single_keys:
            if not _blank(env.get(key)):
                values = [env[key]]
                break

    out: list[str] = []
    seen: set[str] = set()
    for value in values:
        for tid in re.split(r"[,;\s]+", value):
            if not tid:
                continue
            marker = tid.lower() if dedupe == "casefold" else tid
            if marker in seen:
                continue
            seen.add(marker)
            out.append(tid)
    return out


_TENANT_MATCHER_KEY_RE = re.compile(r"^AZURE_TENANT_ID_MATCHER_(\d+)$")


def tenant_name_map(env: Mapping[str, str]) -> dict[str, str]:
    """{tenant_id.lower(): name} from AZURE_TENANT_ID_MATCHER_<n> / ..._<n>_NAME.

    Scans every matching key in ascending numeric slot order (no gap heuristic);
    keeps a slot only when its id is a GUID, not a placeholder, and the name is
    non-empty (both stripped).
    """
    slots = sorted(
        (int(m.group(1)), key)
        for key in env
        for m in [_TENANT_MATCHER_KEY_RE.match(key)]
        if m
    )
    out: dict[str, str] = {}
    for _n, key in slots:
        tid = (env.get(key) or "").strip()
        name = (env.get(f"{key}_NAME") or "").strip()
        if tid and name and TENANT_UUID_RE.match(tid) and not is_placeholder_value(tid):
            out[tid.lower()] = name
    return out


# An id is never shown to an operator (client, tenant, workspace, subscription, or any prefix of one). A tenant is
# shown by its configured friendly name; with none, by this fixed neutral wording.
TENANT_NAME_UNSET = "tenant name not set"


def tenant_display_name(tenant_id: str, names: Optional[Mapping[str, str]] = None) -> Optional[str]:
    """The friendly name for ``tenant_id``, or ``None`` when there is none to show.

    ``names`` is ``{tenant_id.lower(): name}`` (default: ``tenant_name_map(os.environ)``). A name that is empty, equals
    the id (case-insensitive) or is itself GUID-shaped counts as unnamed: an id is never passed off as a name.
    """
    tid = (tenant_id or "").strip()
    if not tid:
        return None
    table = tenant_name_map(os.environ) if names is None else names
    name = str(table.get(tid.lower()) or table.get(tid) or "").strip()
    if not name or name.lower() == tid.lower() or TENANT_UUID_RE.match(name):
        return None
    return name


def tenant_phrase(tenant_id: str, names: Optional[Mapping[str, str]] = None) -> str:
    """``tenant <name>`` when the tenant is named, else ``one tenant``. Never the id."""
    name = tenant_display_name(tenant_id, names)
    return f"tenant {name}" if name else "one tenant"
