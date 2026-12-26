"""KqlLoader — reads .kql files with optional YAML frontmatter.

Zero imports from shared/ or any toolkit module.
Frontmatter is optional; malformed YAML is handled gracefully.
"""
from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

import yaml

_LOG = logging.getLogger(__name__)


class KqlLoader:
    """Loads KQL files from disk, optionally parsing YAML frontmatter.

    Frontmatter format::

        ---
        description: "..."
        mitre_technique: "T1078"
        ---
        SigninLogs | ...

    If the file starts with ``---``, the first ``---``...``---`` block is
    parsed as YAML frontmatter and the KQL body is everything after the
    closing ``---``. If YAML parsing fails, a warning is logged and the full
    file content is returned as the query with empty metadata.
    """

    @staticmethod
    def load(path: Path) -> tuple[str, dict[str, str]]:
        """Read a ``.kql`` file and return ``(query_str, metadata_dict)``.

        Raises FileNotFoundError if path does not exist.
        Raises ValueError if path is not a .kql file.
        """
        if path.suffix != ".kql":
            raise ValueError(f"[query-runner] Expected a .kql file, got: {path}")
        if not path.exists():
            raise FileNotFoundError(f"[query-runner] KQL file not found: {path}")

        content = path.read_text(encoding="utf-8")

        # Detect frontmatter: file must start with "---" on its own line
        if not content.startswith("---"):
            return content.strip(), {}

        # Find the closing ---
        lines = content.splitlines(keepends=True)
        end_idx: int | None = None
        for i, line in enumerate(lines[1:], start=1):
            if line.strip() == "---":
                end_idx = i
                break

        if end_idx is None:
            # Opening --- but no closing --- → treat as plain KQL
            return content.strip(), {}

        frontmatter_text = "".join(lines[1:end_idx])
        kql_body = "".join(lines[end_idx + 1:])

        try:
            parsed: Any = yaml.safe_load(frontmatter_text)
            if isinstance(parsed, dict):
                metadata: dict[str, str] = {
                    str(k): str(v) for k, v in parsed.items()
                }
            else:
                metadata = {}
        except yaml.YAMLError as exc:
            _LOG.warning("[query-runner] YAML frontmatter parse error in %s: %s", path, exc)
            return content.strip(), {}

        return kql_body.strip(), metadata
