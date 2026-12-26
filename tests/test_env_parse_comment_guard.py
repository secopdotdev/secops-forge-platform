"""Tests for parse_env_text — the single canonical .env parser.

Covers:
- shared.secrets.parse_env_text  (canonical source)
- shared.config._parse_env_text  (alias via import — same object)
- run._parse_env_text            (lazy-import shim, loaded via importlib)

The parser must:
- Drop lines where the value is empty after quote-stripping
- Drop lines where the value is a bare ``# comment`` (intentionally left unset)
- Strip trailing inline comments (``KEY=value  # note`` → ``value``)

Previously 5 separate copies drifted; this file is the single regression guard.
"""
from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

def _load_run():
    spec = importlib.util.spec_from_file_location("run", REPO / "run.py")
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)  # type: ignore[union-attr]
    return mod


def _secrets_parse(text: str) -> dict:
    from shared.secrets import parse_env_text
    return parse_env_text(text)


def _config_parse(text: str) -> dict:
    from shared.config import _parse_env_text  # type: ignore[attr-defined]
    return _parse_env_text(text)


def _run_parse(text: str) -> dict:
    mod = _load_run()
    return mod._parse_env_text(text)


# ---------------------------------------------------------------------------
# parametrized corpus
# ---------------------------------------------------------------------------

CASES = [
    pytest.param("KEY=",             {},               id="bare-empty"),
    pytest.param('KEY=""',           {},               id="double-quoted-empty"),
    pytest.param("KEY=''",           {},               id="single-quoted-empty"),
    pytest.param("KEY=val",          {"KEY": "val"},   id="normal-value-kept"),
    pytest.param('KEY="val"',        {"KEY": "val"},   id="double-quoted-value-kept"),
    pytest.param("KEY='val'",        {"KEY": "val"},   id="single-quoted-value-kept"),
    pytest.param("KEY=  # fill me",  {},               id="bare-comment-unset"),
    pytest.param("KEY=val  # note",  {"KEY": "val"},   id="trailing-inline-comment-stripped"),
    pytest.param("# full-line-cmt",  {},               id="full-line-comment-skipped"),
]


@pytest.mark.parametrize("line,expected", CASES)
def test_parse_env_text_secrets(line: str, expected: dict):
    """shared.secrets.parse_env_text (canonical source)."""
    assert _secrets_parse(line) == expected


@pytest.mark.parametrize("line,expected", CASES)
def test_parse_env_text_config(line: str, expected: dict):
    """shared.config._parse_env_text is the same function (imported alias)."""
    assert _config_parse(line) == expected


@pytest.mark.parametrize("line,expected", CASES)
def test_parse_env_text_run(line: str, expected: dict):
    """run._parse_env_text is a lazy-import shim for the same function."""
    assert _run_parse(line) == expected
