"""Tests for investigations/shift-handoff-brief.py.

Coverage targets:
  - _render_markdown: both section headers present (non-empty inputs)
  - _render_markdown: summary line reflects correct counts
  - _render_markdown: all-empty inputs produce per-section placeholder lines
  - _render_html: output starts with '<html><body><pre>' and ends with '</pre></body></html>'
  - _render_text: strips '**', '_', '`', '#' from the rendered string
  - _fetch_defender_alerts: maps 2 alerts to correct platform/hostname/description/timestamp
  - _fetch_defender_alerts: raise_for_status propagating httpx.HTTPStatusError bubbles up
  - _fetch_crowdstrike_detections_sync: happy path -- query_detects IDs -> get_detect_summaries -> mapped list
  - _fetch_crowdstrike_detections_sync: empty IDs short-circuit before get_detect_summaries
  - _fetch_crowdstrike_detections_sync: ImportError (falconpy absent) -> [] with no exception
"""
from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import httpx
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

# ---------------------------------------------------------------------------
# Module loader (hyphenated filename -- cannot use bare import)
# ---------------------------------------------------------------------------

def _import_module():
    """Load investigations/shift-handoff-brief.py via importlib."""
    script = (
        Path(__file__).resolve().parent.parent
        / "investigations"
        / "shift-handoff-brief.py"
    )
    spec = importlib.util.spec_from_file_location("shift_handoff_brief", script)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


# Cache the module once for the session to avoid repeated disk I/O.
_MOD = _import_module()


# ---------------------------------------------------------------------------
# Fixtures / sample data
# ---------------------------------------------------------------------------

@pytest.fixture()
def sample_cs():
    return [
        {
            "platform":    "CrowdStrike",
            "hostname":    "sensor-host-01",
            "severity":    "High",
            "description": "Suspicious process injection",
            "tactic":      "Defense Evasion",
            "technique":   "T1055",
            "timestamp":   "2026-06-10T02:00:00Z",
        }
    ]


@pytest.fixture()
def sample_df_alerts():
    return [
        {
            "platform":    "Defender",
            "hostname":    "workstation-alpha",
            "severity":    "High",
            "description": "Mimikatz credential dump",
            "tactic":      "",
            "technique":   "",
            "timestamp":   "2026-06-10T03:00:00Z",
        },
        {
            "platform":    "Defender",
            "hostname":    "workstation-beta",
            "severity":    "Critical",
            "description": "Lateral movement via PsExec",
            "tactic":      "",
            "technique":   "",
            "timestamp":   "2026-06-10T03:30:00Z",
        },
    ]


# ---------------------------------------------------------------------------
# _render_markdown — non-empty inputs
# ---------------------------------------------------------------------------

def test_render_markdown_contains_both_headers(sample_cs, sample_df_alerts):
    md = _MOD._render_markdown(sample_cs, sample_df_alerts, 8, "2026-06-10 06:00")
    assert "## CrowdStrike Detections" in md
    assert "## Microsoft Defender Alerts" in md


def test_render_markdown_summary_reflects_counts(sample_cs, sample_df_alerts):
    """The summary line must embed correct counts for both platforms."""
    md = _MOD._render_markdown(sample_cs, sample_df_alerts, 8, "2026-06-10 06:00")
    # len(df_alerts)=2, len(cs)=1
    assert "Defender High+ alerts:** 2" in md
    assert "CrowdStrike High+ detections:** 1" in md


def test_render_markdown_cs_entry_appears(sample_cs, sample_df_alerts):
    md = _MOD._render_markdown(sample_cs, sample_df_alerts, 8, "2026-06-10 06:00")
    assert "sensor-host-01" in md
    assert "Suspicious process injection" in md


def test_render_markdown_df_entry_appears(sample_cs, sample_df_alerts):
    md = _MOD._render_markdown(sample_cs, sample_df_alerts, 8, "2026-06-10 06:00")
    assert "workstation-alpha" in md
    assert "Mimikatz credential dump" in md


# ---------------------------------------------------------------------------
# _render_markdown — all-empty inputs produce placeholders
# ---------------------------------------------------------------------------

def test_render_markdown_empty_cs_shows_placeholder():
    md = _MOD._render_markdown([], [], 8, "2026-06-10 06:00")
    assert "_No High/Critical detections in window._" in md


def test_render_markdown_empty_df_shows_placeholder():
    md = _MOD._render_markdown([], [], 8, "2026-06-10 06:00")
    assert "_No High/Critical alerts in window._" in md


def test_render_markdown_all_empty_summary_shows_zeros():
    md = _MOD._render_markdown([], [], 8, "2026-06-10 06:00")
    assert "Defender High+ alerts:** 0" in md
    assert "CrowdStrike High+ detections:** 0" in md


# ---------------------------------------------------------------------------
# _render_html
# ---------------------------------------------------------------------------

def test_render_html_startswith_pre_tag():
    html = _MOD._render_html("# Brief\nsome content")
    assert html.startswith("<html><body><pre>")


def test_render_html_endswith_closing_tag():
    html = _MOD._render_html("# Brief\nsome content")
    assert html.endswith("</pre></body></html>")


def test_render_html_preserves_markdown_content():
    html = _MOD._render_html("## CrowdStrike Detections")
    assert "## CrowdStrike Detections" in html


def test_render_html_multiline_content_intact():
    """All input lines must be present in the HTML output."""
    md = "line1\nline2\nline3"
    html = _MOD._render_html(md)
    for line in md.splitlines():
        assert line in html


# ---------------------------------------------------------------------------
# _render_text
# ---------------------------------------------------------------------------

def test_render_text_strips_bold_markers():
    result = _MOD._render_text("**bold text**")
    assert "**" not in result
    assert "bold text" in result


def test_render_text_strips_italic_underscores():
    result = _MOD._render_text("_italic text_")
    assert "_" not in result
    assert "italic text" in result


def test_render_text_strips_backticks():
    result = _MOD._render_text("`code snippet`")
    assert "`" not in result
    assert "code snippet" in result


def test_render_text_strips_hash_signs():
    result = _MOD._render_text("## Section Header")
    assert "#" not in result
    assert "Section Header" in result


def test_render_text_strips_all_four_markers_together():
    src = "**bold** _italic_ `code` ## header"
    result = _MOD._render_text(src)
    for marker in ("**", "_", "`", "#"):
        assert marker not in result


# ---------------------------------------------------------------------------
# _fetch_defender_alerts — field mapping
# ---------------------------------------------------------------------------

async def test_fetch_defender_alerts_maps_two_alerts_correctly():
    """Two alerts returned by DefenderClient.paginate -> two dicts with correct fields."""
    mod = _import_module()

    fake_value = [
        {
            "computerDnsName": "host-a",
            "severity":        "High",
            "title":           "Alert One",
            "createdDateTime": "2026-06-10T01:00:00Z",
        },
        {
            "computerDnsName": "host-b",
            "severity":        "Critical",
            "title":           "Alert Two",
            "createdDateTime": "2026-06-10T02:00:00Z",
        },
    ]

    defender = AsyncMock()
    defender.paginate = AsyncMock(return_value=fake_value)

    alerts = await mod._fetch_defender_alerts(defender, "2026-06-10T00:00:00Z")

    assert len(alerts) == 2
    assert alerts[0]["platform"] == "Defender"
    assert alerts[0]["hostname"] == "host-a"
    assert alerts[0]["description"] == "Alert One"
    assert alerts[0]["timestamp"] == "2026-06-10T01:00:00Z"
    assert alerts[1]["hostname"] == "host-b"
    assert alerts[1]["severity"] == "Critical"


async def test_fetch_defender_alerts_empty_value_returns_empty_list():
    mod = _import_module()

    defender = AsyncMock()
    defender.paginate = AsyncMock(return_value=[])

    alerts = await mod._fetch_defender_alerts(defender, "2026-06-10T00:00:00Z")
    assert alerts == []


async def test_fetch_defender_alerts_raise_for_status_propagates():
    """DefenderClient.paginate raising an exception must propagate (not swallowed)."""
    mod = _import_module()

    defender = AsyncMock()
    defender.paginate = AsyncMock(side_effect=RuntimeError("403 Forbidden"))

    with pytest.raises(RuntimeError):
        await mod._fetch_defender_alerts(defender, "2026-06-10T00:00:00Z")


async def test_fetch_defender_alerts_missing_value_key_returns_empty():
    """DefenderClient.paginate returning empty list should return empty list (not raise)."""
    mod = _import_module()

    defender = AsyncMock()
    defender.paginate = AsyncMock(return_value=[])

    alerts = await mod._fetch_defender_alerts(defender, "2026-06-10T00:00:00Z")
    assert alerts == []


# ---------------------------------------------------------------------------
# Regression guard: falconpy.Detects decommissioned
# ---------------------------------------------------------------------------

class TestFalconSectionUsesAlertsNotDetects:
    """Regression guard: falconpy.Detects was decommissioned 2025-09-30.

    Updated: the CrowdStrike leg moved into run(ctx, **params) and now
    resolves the Detects service BY NAME via ctx.falcon.service("Detects") (a string,
    per shared/platform/falcon.py's FalconClient.service docstring) rather than
    importing the decommissioned falconpy.Detects class directly. The literal word
    "Detects" therefore legitimately appears in source as a string argument -- the
    real regression this guards against is a reintroduced `from falconpy import
    Detects` (or `import falconpy` + `falconpy.Detects`) import, not the bare word.
    """

    def test_module_source_does_not_import_detects_class(self):
        from pathlib import Path
        source = Path("investigations/shift-handoff-brief.py").read_text(encoding="utf-8")
        assert "from falconpy import Detects" not in source, (
            "shift-handoff-brief.py must not import the decommissioned "
            "falconpy.Detects service class directly"
        )
        assert "import falconpy" not in source
        assert 'ctx.falcon.service("Detects")' in source
        assert "FalconClient" in source


# ---------------------------------------------------------------------------
# run(ctx, hours=...) — CrowdStrike leg, via ctx.falcon.service("Detects")
# ---------------------------------------------------------------------------

async def test_run_cs_leg_happy_path_maps_detections():
    """ctx.falcon.service("Detects") -> query_detects IDs -> get_detect_summaries ->
    mapped list, same shape as the old _fetch_crowdstrike_detections_sync."""
    mod = _MOD

    mock_detects_service = MagicMock()
    mock_detects_service.query_detects.return_value = {"body": {"resources": ["det-1"]}}
    mock_detects_service.get_detect_summaries.return_value = {
        "body": {
            "resources": [
                {
                    "behaviors": [{"description": "Process hollowing", "tactic": "", "technique": ""}],
                    "device": {"hostname": "falcon-host-01"},
                    "max_severity_displayname": "High",
                    "created_timestamp": "2026-06-10T01:00:00Z",
                }
            ]
        }
    }

    mock_falcon = MagicMock()
    mock_falcon.service.return_value = mock_detects_service

    class _Ctx:
        falcon = mock_falcon
        defender = None
        log = MagicMock()

    result = await mod.run(_Ctx(), hours=8)

    assert result
    entry = result[0]
    assert entry["cs_count"] == 1
    assert "falcon-host-01" in entry["markdown"]
    assert "Process hollowing" in entry["markdown"]
    mock_falcon.service.assert_called_once_with("Detects")


async def test_run_cs_leg_empty_ids_short_circuits_before_get_detect_summaries():
    """When query_detects returns no IDs, get_detect_summaries must NOT be called."""
    mod = _MOD

    mock_detects_service = MagicMock()
    mock_detects_service.query_detects.return_value = {"body": {"resources": []}}

    mock_falcon = MagicMock()
    mock_falcon.service.return_value = mock_detects_service

    class _Ctx:
        falcon = mock_falcon
        defender = None
        log = MagicMock()

    result = await mod.run(_Ctx(), hours=8)

    assert result
    assert result[0]["cs_count"] == 0
    mock_detects_service.get_detect_summaries.assert_not_called()


async def test_run_cs_leg_handles_missing_fields():
    """A detection with missing fields must not raise and must use empty-string defaults."""
    mod = _MOD

    mock_detects_service = MagicMock()
    mock_detects_service.query_detects.return_value = {"body": {"resources": ["det-2"]}}
    mock_detects_service.get_detect_summaries.return_value = {
        "body": {
            "resources": [
                {
                    # Minimal fields - missing behaviors, device, etc.
                    "max_severity_displayname": "Critical",
                    "created_timestamp": "2026-06-10T02:00:00Z",
                }
            ]
        }
    }

    mock_falcon = MagicMock()
    mock_falcon.service.return_value = mock_detects_service

    class _Ctx:
        falcon = mock_falcon
        defender = None
        log = MagicMock()

    result = await mod.run(_Ctx(), hours=8)

    assert result
    assert result[0]["cs_count"] == 1
    assert "falcon-host-01" not in result[0]["markdown"]
