"""Tests for query_runner.loader — KqlLoader."""
from __future__ import annotations

from pathlib import Path

import pytest

from query_runner.loader import KqlLoader


class TestKqlLoaderBasic:
    def test_plain_kql_no_frontmatter(self, tmp_path: Path) -> None:
        f = tmp_path / "hunt.kql"
        f.write_text("SecurityAlert | take 10", encoding="utf-8")
        query, meta = KqlLoader.load(f)
        assert query == "SecurityAlert | take 10"
        assert meta == {}

    def test_strips_leading_trailing_whitespace(self, tmp_path: Path) -> None:
        f = tmp_path / "hunt.kql"
        f.write_text("\n  Heartbeat | take 5  \n", encoding="utf-8")
        query, meta = KqlLoader.load(f)
        assert query == "Heartbeat | take 5"

    def test_missing_file_raises_file_not_found(self, tmp_path: Path) -> None:
        with pytest.raises(FileNotFoundError):
            KqlLoader.load(tmp_path / "missing.kql")

    def test_non_kql_extension_raises_value_error(self, tmp_path: Path) -> None:
        f = tmp_path / "query.txt"
        f.write_text("Heartbeat", encoding="utf-8")
        with pytest.raises(ValueError, match=r"\.kql"):
            KqlLoader.load(f)


class TestKqlLoaderFrontmatter:
    def test_yaml_frontmatter_parsed(self, tmp_path: Path) -> None:
        content = "---\ndescription: test hunt\nauthor: analyst\n---\nHeartbeat | take 1"
        f = tmp_path / "hunt.kql"
        f.write_text(content, encoding="utf-8")
        query, meta = KqlLoader.load(f)
        assert query == "Heartbeat | take 1"
        assert meta["description"] == "test hunt"
        assert meta["author"] == "analyst"

    def test_frontmatter_values_are_strings(self, tmp_path: Path) -> None:
        content = "---\ntimeout: 120\nenabled: true\n---\nHeartbeat"
        f = tmp_path / "hunt.kql"
        f.write_text(content, encoding="utf-8")
        _, meta = KqlLoader.load(f)
        assert meta["timeout"] == "120"
        assert meta["enabled"] == "True"

    def test_missing_closing_delimiter_returns_full_content(self, tmp_path: Path) -> None:
        content = "---\ndescription: unclosed\nHeartbeat | take 1"
        f = tmp_path / "hunt.kql"
        f.write_text(content, encoding="utf-8")
        query, meta = KqlLoader.load(f)
        # No closing ---, treated as plain KQL
        assert meta == {}
        assert "Heartbeat" in query

    def test_empty_frontmatter_returns_empty_meta(self, tmp_path: Path) -> None:
        content = "---\n---\nSigninLogs | take 5"
        f = tmp_path / "hunt.kql"
        f.write_text(content, encoding="utf-8")
        query, meta = KqlLoader.load(f)
        assert query == "SigninLogs | take 5"
        assert meta == {}

    def test_bad_yaml_degrades_gracefully(self, tmp_path: Path) -> None:
        # YAML with a tab character (invalid YAML)
        content = "---\nkey:\tvalue\n---\nHeartbeat"
        f = tmp_path / "hunt.kql"
        f.write_text(content, encoding="utf-8")
        # Should not raise; returns full content with empty meta
        query, meta = KqlLoader.load(f)
        assert meta == {}
        # content returned (full file on graceful degrade)
        assert len(query) > 0

    def test_multiline_kql_body_preserved(self, tmp_path: Path) -> None:
        content = (
            "---\ndescription: multi\n---\n"
            "SecurityAlert\n| where Severity == 'High'\n| take 50"
        )
        f = tmp_path / "hunt.kql"
        f.write_text(content, encoding="utf-8")
        query, _ = KqlLoader.load(f)
        assert "SecurityAlert" in query
        assert "Severity" in query
        assert "take 50" in query
