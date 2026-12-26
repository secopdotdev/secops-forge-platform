"""Tests for shared.config.ensure_secrets_loaded() / _ensure_secrets_loaded_sync()."""
from __future__ import annotations

import os
from unittest.mock import MagicMock, patch
from pathlib import Path

import pytest


# ── Warm keyring (sentinel present) ──────────────────────────────────────────

def test_warm_keyring_loads_secrets_into_environ(monkeypatch):
    """When the keyring sentinel exists, secrets are loaded into os.environ."""
    monkeypatch.delenv("MY_SECRET", raising=False)

    fake_kr = MagicMock()
    fake_kr.get_password.side_effect = lambda svc, key: {
        "__keys__": "MY_SECRET,OTHER_KEY",
        "MY_SECRET": "s3cr3t",
        "OTHER_KEY": "other_val",
    }.get(key)

    with patch.dict("sys.modules", {"keyring": fake_kr}):
        from shared import config as _cfg
        # An RO bundle takes priority over the keyring warm path unconditionally —
        # force "no RO bundle" so this test isolates the warm-keyring load itself.
        monkeypatch.setattr(_cfg, "_find_env_file", lambda: None)
        _cfg._ensure_secrets_loaded_sync()

    assert os.environ.get("MY_SECRET") == "s3cr3t"


def test_warm_keyring_overrides_already_set_vars(monkeypatch):
    """Vault is authoritative: keyring values override an already-set os.environ.

    Changed 2026-06-09 (config-split): the keyring (tier 1) now overrides
    os.environ unconditionally so a stale setx/registry value cannot beat the
    vault. Previously this skipped already-set vars (only-if-blank).
    """
    monkeypatch.setenv("PRESENT_KEY", "already_set")

    fake_kr = MagicMock()
    fake_kr.get_password.side_effect = lambda svc, key: {
        "__keys__": "PRESENT_KEY",
        "PRESENT_KEY": "keyring_value",
    }.get(key)

    with patch.dict("sys.modules", {"keyring": fake_kr}):
        from shared import config as _cfg
        monkeypatch.setattr(_cfg, "_find_env_file", lambda: None)
        _cfg._ensure_secrets_loaded_sync()

    assert os.environ["PRESENT_KEY"] == "keyring_value"


# ── Cold keyring (no sentinel) — .env.7z path ────────────────────────────────

def test_cold_keyring_reads_env_7z_file(tmp_path, monkeypatch):
    """Cold keyring with a .env.7z archive loads its values into os.environ and keyring."""
    monkeypatch.delenv("COLD_KEY", raising=False)

    env_file = tmp_path / ".env.7z"

    stored: dict = {}

    fake_kr = MagicMock()
    fake_kr.get_password.return_value = None  # sentinel absent

    def _set_password(svc, key, val):
        stored[key] = val

    fake_kr.set_password.side_effect = _set_password

    with patch.dict("sys.modules", {"keyring": fake_kr}), \
         patch("shared.config._find_env_file", return_value=env_file), \
         patch("shared.config._decrypt_env", return_value='COLD_KEY="cold_val"\n'):
        from shared.config import _ensure_secrets_loaded_sync
        _ensure_secrets_loaded_sync()

    assert os.environ.get("COLD_KEY") == "cold_val"
    assert stored.get("COLD_KEY") == "cold_val"
    assert "__keys__" in stored


def test_cold_keyring_sets_sentinel_with_all_keys(tmp_path, monkeypatch):
    """The __keys__ sentinel is written with a comma-separated list of parsed keys."""
    monkeypatch.delenv("KEY_A", raising=False)
    monkeypatch.delenv("KEY_B", raising=False)

    env_file = tmp_path / ".env.7z"

    stored: dict = {}
    fake_kr = MagicMock()
    fake_kr.get_password.return_value = None

    def _set_password(svc, key, val):
        stored[key] = val

    fake_kr.set_password.side_effect = _set_password

    with patch.dict("sys.modules", {"keyring": fake_kr}), \
         patch("shared.config._find_env_file", return_value=env_file), \
         patch("shared.config._decrypt_env", return_value="KEY_A=val_a\nKEY_B=val_b\n"):
        from shared.config import _ensure_secrets_loaded_sync
        _ensure_secrets_loaded_sync()

    sentinel = stored.get("__keys__", "")
    assert "KEY_A" in sentinel
    assert "KEY_B" in sentinel


# ── _parse_env_text() ─────────────────────────────────────────────────────────

def test_parse_env_text_basic():
    from shared.config import _parse_env_text
    result = _parse_env_text('FOO=bar\nBAZ="quoted"\n')
    assert result == {"FOO": "bar", "BAZ": "quoted"}


def test_parse_env_text_ignores_comments():
    from shared.config import _parse_env_text
    result = _parse_env_text("# comment\nKEY=val\n")
    assert "KEY" in result
    assert len(result) == 1


def test_parse_env_text_ignores_blank_lines():
    from shared.config import _parse_env_text
    result = _parse_env_text("\n\nKEY=val\n\n")
    assert result == {"KEY": "val"}


def test_parse_env_text_strips_single_quotes():
    from shared.config import _parse_env_text
    result = _parse_env_text("KEY='value'\n")
    assert result["KEY"] == "value"


def test_parse_env_text_strips_inline_comments():
    from shared.config import _parse_env_text
    result = _parse_env_text("KEY=val  # this is a comment\n")
    assert result == {"KEY": "val"}


# ── comment-guard regression (2026-06-28): empty value + inline comment ───────
# shared.config._parse_env_text had drifted from run.py's copy and lacked the
# "value starts with #" guard, so an empty template key like
#   REQUESTS_CA_BUNDLE=                  # CA bundle for the `requests` library
# leaked the comment text as the value. load_tunables injected it into
# os.environ; _verify() then fed it to ssl.create_default_context(cafile=...)
# and the bootstrap network check died with FileNotFoundError. Pin BOTH copies.

def _both_env_parsers():
    """Return [(label, parser)] for the config and run copies of _parse_env_text."""
    from shared.config import _parse_env_text as cfg_parse
    import run
    return [("config", cfg_parse), ("run", run._parse_env_text)]


@pytest.mark.parametrize("label,parse", _both_env_parsers())
@pytest.mark.parametrize("line", [
    "REQUESTS_CA_BUNDLE=                  # CA bundle for the `requests` library (standard env var)",
    "HTTPS_PROXY=                         # HTTPS proxy -- standard env var read by requests, httpx, curl",
    "CURL_CA_BUNDLE=   # path",
    "KEY=# no space before the hash",
    "KEY=",
])
def test_parse_env_text_never_leaks_comment_as_value(label, parse, line):
    """No parser copy may ever emit a value that is (or starts with) a '#' comment."""
    result = parse(line + "\n")
    for key, value in result.items():
        assert not value.startswith("#"), (
            f"{label}._parse_env_text leaked a comment into {key!r}: {value!r}"
        )
    # The realistic, fully-commented template keys must be dropped entirely.
    assert "REQUESTS_CA_BUNDLE" not in result
    assert "HTTPS_PROXY" not in result


@pytest.mark.parametrize("label,parse", _both_env_parsers())
def test_parse_env_text_keeps_quoted_hash_value(label, parse):
    """A genuine '#'-leading value survives when quoted, per dotenv convention."""
    result = parse('SECRET="#abc123"\n')
    assert result["SECRET"] == "#abc123", f"{label} mangled a quoted #-value"


# ── _ensure_secrets_loaded_sync decrypt failure ───────────────────────────────

def test_decrypt_failure_logs_to_stderr(capsys, monkeypatch):
    """When _decrypt_env returns None, a warning is printed to stderr."""
    fake_kr = MagicMock()
    fake_kr.get_password.return_value = None  # cold keyring — no sentinel

    with patch.dict("sys.modules", {"keyring": fake_kr}), \
         patch("shared.config._find_env_file", return_value=Path("/fake/.env.7z")), \
         patch("shared.config._decrypt_env", return_value=None):
        from shared.config import _ensure_secrets_loaded_sync
        _ensure_secrets_loaded_sync()

    captured = capsys.readouterr()
    assert "[config]" in captured.err


# ── No keyring installed ──────────────────────────────────────────────────────

def test_no_keyring_returns_silently(monkeypatch):
    """If keyring is not installed, ensure_secrets_loaded does nothing."""
    import sys
    saved = sys.modules.pop("keyring", None)
    sys.modules["keyring"] = None  # type: ignore[assignment]
    try:
        from shared.config import _ensure_secrets_loaded_sync
        _ensure_secrets_loaded_sync()  # must not raise
    finally:
        if saved is not None:
            sys.modules["keyring"] = saved
        else:
            sys.modules.pop("keyring", None)
