"""Tests for utilities/ioc-enrich.py.

Hermetic — the M11 enrichment is patched (no FalconPy/network). The load-bearing test feeds
the emitted CSV through ioc-pusher.py's own _load_iocs_from_csv to guarantee the round-trip.
"""
from __future__ import annotations

import importlib.util
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from shared.result import IntelResultRow


def _import(rel_path: str, mod_name: str):
    script = Path(__file__).resolve().parent.parent / rel_path
    spec = importlib.util.spec_from_file_location(mod_name, script)
    mod = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture(scope="module")
def mod():
    return _import("utilities/ioc-enrich.py", "ioc_enrich")


def _write_input(path: Path, rows: list[dict]):
    import csv
    cols = ["ioc_type", "ioc_value", "action", "expiration_days"]
    with path.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=cols)
        w.writeheader()
        for r in rows:
            w.writerow({c: r.get(c, "") for c in cols})


# ---------------------------------------------------------------------------
# Decision rule + input
# ---------------------------------------------------------------------------

def test_suggested_action_rule(mod):
    assert mod._suggested_action("HIGH") == "block"
    assert mod._suggested_action("medium") == "detect"
    assert mod._suggested_action("low") == "none"
    assert mod._suggested_action("unverified") == "none"
    assert mod._suggested_action("") == "none"


def test_read_iocs_validates_and_preserves(mod, tmp_path):
    p = tmp_path / "in.csv"
    _write_input(p, [
        {"ioc_type": "HASH", "ioc_value": "abc", "action": "block", "expiration_days": "30"},
        {"ioc_type": "bogus", "ioc_value": "x"},          # invalid type -> skipped
        {"ioc_type": "ip", "ioc_value": ""},              # empty value -> skipped
        {"ioc_type": "domain", "ioc_value": "evil.com"},  # no action -> default detect
    ])
    iocs = mod._read_iocs(str(p))
    assert len(iocs) == 2
    assert iocs[0] == {"ioc_type": "hash", "ioc_value": "abc", "action": "block", "expiration_days": "30"}
    assert iocs[1]["action"] == "detect"     # default applied


# ---------------------------------------------------------------------------
# Output row build
# ---------------------------------------------------------------------------

def _intel(confidence, status="ok"):
    return IntelResultRow(status=status, malicious_confidence=confidence,
                          malware_families="X", actors="A", kill_chains="c2", report_count=1)


def test_build_row_high_suggests_block_no_apply(mod):
    ioc = {"ioc_type": "hash", "ioc_value": "abc", "action": "detect", "expiration_days": "30"}
    row = mod._build_output_row(ioc, _intel("high"), apply_suggestion=False, enriched_at="T")
    assert row["suggested_action"] == "block"
    assert row["action"] == "detect"          # NOT overwritten without --apply-suggestion


def test_apply_suggestion_overwrites_action(mod):
    ioc = {"ioc_type": "hash", "ioc_value": "abc", "action": "detect", "expiration_days": "30"}
    row = mod._build_output_row(ioc, _intel("high"), apply_suggestion=True, enriched_at="T")
    assert row["action"] == "block"           # promoted


def test_apply_suggestion_does_not_demote_block_to_detect(mod):
    """Bug: medium confidence suggested 'detect' must NOT demote an existing 'block' action."""
    ioc = {"ioc_type": "hash", "ioc_value": "abc", "action": "block", "expiration_days": "30"}
    row = mod._build_output_row(ioc, _intel("medium"), apply_suggestion=True, enriched_at="T")
    assert row["suggested_action"] == "detect"  # suggestion is detect
    assert row["action"] == "block"             # existing block must NOT be demoted


def test_apply_suggestion_promotes_detect_to_block(mod):
    """High confidence 'block' suggestion must promote a 'detect' action."""
    ioc = {"ioc_type": "hash", "ioc_value": "abc", "action": "detect", "expiration_days": "30"}
    row = mod._build_output_row(ioc, _intel("high"), apply_suggestion=True, enriched_at="T")
    assert row["action"] == "block"             # promote detect -> block


def test_no_match_keeps_original_action_even_with_apply(mod):
    ioc = {"ioc_type": "hash", "ioc_value": "abc", "action": "detect", "expiration_days": "30"}
    row = mod._build_output_row(ioc, _intel(""), apply_suggestion=True, enriched_at="T")
    assert row["suggested_action"] == "none"
    assert row["action"] == "detect"          # "none" never overwrites a valid action


# ---------------------------------------------------------------------------
# main + the load-bearing round-trip
# ---------------------------------------------------------------------------

def _patch_enrichment(mod, monkeypatch, confidence="high"):
    # Mock _enrich_indicator to return a fake IntelResultRow without making network calls
    async def mock_enrich_indicator(falcon, value, ioc_type):
        return IntelResultRow.ok(
            ioc_value=value, ioc_type=ioc_type, malicious_confidence=confidence,
            malware_families="AsyncRAT", actors="FANCY BEAR", kill_chains="c2", report_count=2,
        )
    monkeypatch.setattr(mod, "_enrich_indicator", mock_enrich_indicator)
    # Mock FalconClient.create to return a MagicMock (no actual API calls)
    monkeypatch.setenv("FALCON_RO_CLIENT_ID", "id")
    monkeypatch.setenv("FALCON_RO_CLIENT_SECRET", "secret")
    monkeypatch.setenv("FALCON_CLOUD", "us-1")
    monkeypatch.setattr("shared.platform.falcon.FalconClient.from_credentials", lambda *a, **k: MagicMock())


async def test_roundtrip_columns_exact(mod, monkeypatch, tmp_path):
    inp = tmp_path / "in.csv"
    out = tmp_path / "out.csv"
    _write_input(inp, [{"ioc_type": "hash", "ioc_value": "abc", "action": "detect", "expiration_days": "30"}])
    _patch_enrichment(mod, monkeypatch)
    monkeypatch.setattr("sys.argv", ["ioc-enrich.py", "--input-csv", str(inp), "--output-csv", str(out)])
    rc = await mod.main(None)
    assert rc == 0
    import csv
    with out.open(newline="", encoding="utf-8") as f:
        header = next(csv.reader(f))
    assert header == mod._OUTPUT_COLS


async def test_ioc_pusher_can_read_output(mod, monkeypatch, tmp_path):
    # LOAD-BEARING: the enriched CSV must round-trip through ioc-pusher's own loader.
    inp = tmp_path / "in.csv"
    out = tmp_path / "out.csv"
    _write_input(inp, [
        {"ioc_type": "hash", "ioc_value": "abc123", "action": "detect", "expiration_days": "30"},
        {"ioc_type": "ip", "ioc_value": "1.2.3.4", "action": "block", "expiration_days": "7"},
    ])
    _patch_enrichment(mod, monkeypatch)
    monkeypatch.setattr("sys.argv", ["ioc-enrich.py", "--input-csv", str(inp), "--output-csv", str(out)])
    rc = await mod.main(None)
    assert rc == 0

    pusher = _import("utilities/ioc-pusher.py", "ioc_pusher")
    parsed = pusher._load_iocs_from_csv(str(out), default_action="detect", default_expiration_days=30)
    assert len(parsed) == 2                    # same IOC count round-tripped
    assert {p["value"] for p in parsed} == {"abc123", "1.2.3.4"}


async def test_min_confidence_filter(mod, monkeypatch, tmp_path):
    inp = tmp_path / "in.csv"
    out = tmp_path / "out.csv"
    _write_input(inp, [
        {"ioc_type": "hash", "ioc_value": "hi", "action": "detect", "expiration_days": "30"},
        {"ioc_type": "hash", "ioc_value": "lo", "action": "detect", "expiration_days": "30"},
    ])
    # hi -> high, lo -> low
    async def mock_enrich_indicator(falcon, value, ioc_type):
        return IntelResultRow.ok(
            ioc_value=value, ioc_type=ioc_type,
            malicious_confidence="high" if value == "hi" else "low",
        )
    monkeypatch.setattr(mod, "_enrich_indicator", mock_enrich_indicator)
    # Mock FalconClient.create to return a MagicMock
    monkeypatch.setenv("FALCON_RO_CLIENT_ID", "id")
    monkeypatch.setenv("FALCON_RO_CLIENT_SECRET", "secret")
    monkeypatch.setenv("FALCON_CLOUD", "us-1")
    monkeypatch.setattr("shared.platform.falcon.FalconClient.from_credentials", lambda *a, **k: MagicMock())
    monkeypatch.setattr("sys.argv", [
        "ioc-enrich.py", "--input-csv", str(inp), "--output-csv", str(out), "--min-confidence", "high",
    ])
    rc = await mod.main(None)
    assert rc == 0
    import csv
    with out.open(newline="", encoding="utf-8") as f:
        data = list(csv.DictReader(f))
    assert [r["ioc_value"] for r in data] == ["hi"]   # low filtered out


# ---------------------------------------------------------------------------
# Characterization: CLI flags, enriched-CSV bytes, the summary line, exit codes,
# the falconpy-missing exit, missing-credential text, F1 (no ssl_verify/proxy). Passes on the
# pre-reshape code AND the reshaped code.
# ---------------------------------------------------------------------------

_FALCON_KEYS = ("FALCON_RO_CLIENT_ID", "FALCON_RO_CLIENT_SECRET", "FALCON_RW_CLIENT_ID",
                "FALCON_RW_CLIENT_SECRET", "FALCON_CLOUD", "HUNT_NO_VERIFY_SSL", "HUNT_PROXY")


def _falcon_env(monkeypatch, *, creds=True, cloud=True):
    for k in _FALCON_KEYS:
        monkeypatch.delenv(k, raising=False)
    if creds:
        monkeypatch.setenv("FALCON_RO_CLIENT_ID", "id")
        monkeypatch.setenv("FALCON_RO_CLIENT_SECRET", "secret")
    if cloud:
        monkeypatch.setenv("FALCON_CLOUD", "us-1")


def _enrich_by_value(mod, monkeypatch, table, seen=None):
    """_enrich_indicator fake: table maps value -> (confidence, status)."""
    async def fake(falcon, value, ioc_type):
        if seen is not None:
            seen.append((falcon, value, ioc_type))
        conf, status = table.get(value, ("", "skipped"))
        if status == "error":
            return IntelResultRow.error(detail="boom", ioc_value=value, ioc_type=ioc_type)
        if status == "skipped":
            return IntelResultRow.skipped(detail="no match", ioc_value=value, ioc_type=ioc_type)
        return IntelResultRow.ok(ioc_value=value, ioc_type=ioc_type, malicious_confidence=conf,
                                 malware_families="fam", actors="act", kill_chains="kc", report_count=3)
    monkeypatch.setattr(mod, "_enrich_indicator", fake)


def test_char_help_flags(mod, capsys):
    with pytest.raises(SystemExit) as e:
        mod._parse_args(["--help"])
    assert e.value.code == 0
    out = " ".join(capsys.readouterr().out.split())
    for frag in (
        "Enrich an ioc-pusher CSV via Falcon Intel and recommend an action.",
        "--input-csv PATH", "ioc-pusher-style CSV", "--output-csv PATH", "Enriched CSV path",
        "--apply-suggestion", "Overwrite action with suggested_action (block/detect only; default off)",
        "--min-confidence {high,medium,low}", "Only emit rows at/above this confidence",
    ):
        assert frag in out


async def test_char_csv_bytes_summary_and_exit0(mod, monkeypatch, tmp_path, capsys):
    from shared.config import load
    _falcon_env(monkeypatch)
    seen = []
    _enrich_by_value(mod, monkeypatch, {"h1": ("high", "ok"), "i1": ("medium", "ok"), "d1": ("low", "ok"),
                                        "u1": ("", "skipped")}, seen)
    monkeypatch.setattr("shared.platform.falcon.FalconClient.from_credentials", lambda *a, **k: "FALCON")
    inp, out = tmp_path / "in.csv", tmp_path / "out.csv"
    _write_input(inp, [
        {"ioc_type": "hash", "ioc_value": "h1", "action": "detect", "expiration_days": "30"},
        {"ioc_type": "ip", "ioc_value": "i1", "action": "", "expiration_days": ""},
        {"ioc_type": "domain", "ioc_value": "d1", "action": "block", "expiration_days": "7"},
        {"ioc_type": "url", "ioc_value": "u1", "action": "detect", "expiration_days": ""},
        {"ioc_type": "bogus", "ioc_value": "zz", "action": "detect", "expiration_days": ""},
    ])
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("sys.argv", ["ioc-enrich.py", "--input-csv", str(inp), "--output-csv", str(out),
                                     "--apply-suggestion"])
    assert await mod.main(load()) == 0
    assert seen == [("FALCON", "h1", "hash"), ("FALCON", "i1", "ip"), ("FALCON", "d1", "domain"),
                    ("FALCON", "u1", "url")]
    import re
    got = re.sub(r"(?m)(,)\d{4}-\d{2}-\d{2}T[^,\n]*$", r"\1<TS>", out.read_text(encoding="utf-8"))
    assert got.replace("\r\n", "\n") == (
        "ioc_type,ioc_value,action,expiration_days,malicious_confidence,malware_families,actors,kill_chains,"
        "report_count,suggested_action,enrich_status,enrich_detail,enriched_at_utc\n"
        "hash,h1,block,30,high,fam,act,kc,3,block,ok,,<TS>\n"
        "ip,i1,detect,,medium,fam,act,kc,3,detect,ok,,<TS>\n"
        "domain,d1,block,7,low,fam,act,kc,3,none,ok,,<TS>\n"
        "url,u1,detect,,,,,,0,none,skipped,no match,<TS>\n"
    )
    assert capsys.readouterr().out == (
        f"4 enriched, 1 high / 1 medium / 1 low / 1 unmatched; 1 promoted to block -> {out}\n"
    )


async def test_char_error_row_exit1_and_still_writes(mod, monkeypatch, tmp_path, capsys):
    from shared.config import load
    _falcon_env(monkeypatch)
    _enrich_by_value(mod, monkeypatch, {"h1": ("", "error")})
    monkeypatch.setattr("shared.platform.falcon.FalconClient.from_credentials", lambda *a, **k: "FALCON")
    inp, out = tmp_path / "in.csv", tmp_path / "out.csv"
    _write_input(inp, [{"ioc_type": "hash", "ioc_value": "h1"}])
    monkeypatch.setattr("sys.argv", ["ioc-enrich.py", "--input-csv", str(inp), "--output-csv", str(out)])
    assert await mod.main(load()) == 1
    assert out.exists() and ",error,boom," in out.read_text(encoding="utf-8")
    assert capsys.readouterr().out == f"1 enriched, 0 high / 0 medium / 0 low / 1 unmatched; 0 promoted to block -> {out}\n"


async def test_char_min_confidence_filters_before_counting(mod, monkeypatch, tmp_path, capsys):
    from shared.config import load
    _falcon_env(monkeypatch)
    _enrich_by_value(mod, monkeypatch, {"hi": ("high", "ok"), "mid": ("medium", "ok"), "bad": ("", "error")})
    monkeypatch.setattr("shared.platform.falcon.FalconClient.from_credentials", lambda *a, **k: "FALCON")
    inp, out = tmp_path / "in.csv", tmp_path / "out.csv"
    _write_input(inp, [{"ioc_type": "hash", "ioc_value": v} for v in ("hi", "mid", "bad")])
    monkeypatch.setattr("sys.argv", ["ioc-enrich.py", "--input-csv", str(inp), "--output-csv", str(out),
                                     "--min-confidence", "medium"])
    # the error row ("" confidence, rank 0) is filtered out BEFORE it is counted -> exit 0
    assert await mod.main(load()) == 0
    assert capsys.readouterr().out == f"2 enriched, 1 high / 1 medium / 0 low / 0 unmatched; 1 promoted to block -> {out}\n"


async def test_char_empty_input_writes_header_only_exit0(mod, monkeypatch, tmp_path, capsys):
    from shared.config import load
    _falcon_env(monkeypatch)
    monkeypatch.setattr("shared.platform.falcon.FalconClient.from_credentials", lambda *a, **k: "FALCON")
    inp, out = tmp_path / "in.csv", tmp_path / "out.csv"
    _write_input(inp, [])
    monkeypatch.setattr("sys.argv", ["ioc-enrich.py", "--input-csv", str(inp), "--output-csv", str(out)])
    assert await mod.main(load()) == 0
    assert out.read_text(encoding="utf-8").replace("\r\n", "\n") == ",".join(mod._OUTPUT_COLS) + "\n"
    assert capsys.readouterr().out == f"0 enriched, 0 high / 0 medium / 0 low / 0 unmatched; 0 promoted to block -> {out}\n"


async def test_char_default_output_path_is_cwd_timestamped(mod, monkeypatch, tmp_path, capsys):
    from shared.config import load
    _falcon_env(monkeypatch)
    monkeypatch.setattr("shared.platform.falcon.FalconClient.from_credentials", lambda *a, **k: "FALCON")
    inp = tmp_path / "in.csv"
    _write_input(inp, [])
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("sys.argv", ["ioc-enrich.py", "--input-csv", str(inp)])
    assert await mod.main(load()) == 0
    files = [p.name for p in tmp_path.iterdir() if p.name.startswith("ioc-enrich-results-")]
    assert len(files) == 1 and files[0].endswith(".csv")
    assert capsys.readouterr().out.rstrip().endswith(str(tmp_path / files[0]))


async def test_char_falconpy_missing_exits1_without_writing(mod, monkeypatch, tmp_path, capsys):
    from shared.config import load
    _falcon_env(monkeypatch)

    def no_falconpy(*a, **k):
        raise ImportError("falconpy")

    monkeypatch.setattr("shared.platform.falcon.FalconClient.from_credentials", no_falconpy)
    inp, out = tmp_path / "in.csv", tmp_path / "out.csv"
    _write_input(inp, [{"ioc_type": "hash", "ioc_value": "h1"}])
    monkeypatch.setattr("sys.argv", ["ioc-enrich.py", "--input-csv", str(inp), "--output-csv", str(out)])
    assert await mod.main(load()) == 1
    cap = capsys.readouterr()
    assert cap.out == "" and cap.err == "falconpy not installed — cannot enrich.\n"
    assert not out.exists()


async def test_load_config_importerror_propagates_not_mislabeled_as_falconpy(mod, monkeypatch, tmp_path):
    """A direct main(None) caller never loaded secrets — if
    load_config() itself raises ImportError (e.g. a missing tomli dependency), that must
    propagate as-is, not get caught by the broad ``except ImportError`` around execute() and
    mislabeled as 'falconpy not installed'."""

    def no_tomli():
        raise ImportError("No module named 'tomli'")

    monkeypatch.setattr(mod, "load_config", no_tomli)
    inp = tmp_path / "in.csv"
    _write_input(inp, [{"ioc_type": "hash", "ioc_value": "h1"}])
    monkeypatch.setattr("sys.argv", ["ioc-enrich.py", "--input-csv", str(inp)])
    with pytest.raises(ImportError, match="tomli"):
        await mod.main(None)


async def test_char_missing_credentials_exit_text_is_falcon_create_text(mod, monkeypatch, tmp_path):
    from shared.config import load
    from shared.platform.falcon import FalconClient
    _falcon_env(monkeypatch, creds=False, cloud=False)
    with pytest.raises(SystemExit) as want:
        FalconClient.create("ro")
    inp, out = tmp_path / "in.csv", tmp_path / "out.csv"
    _write_input(inp, [{"ioc_type": "hash", "ioc_value": "h1"}])
    monkeypatch.setattr("sys.argv", ["ioc-enrich.py", "--input-csv", str(inp), "--output-csv", str(out)])
    with pytest.raises(SystemExit) as got:
        await mod.main(load())
    assert got.value.code == want.value.code and "No complete credential pair" in str(got.value.code)
    assert not out.exists()


async def test_char_missing_falcon_cloud_exit_text_is_falcon_create_text(mod, monkeypatch, tmp_path):
    from shared.config import load
    from shared.platform.falcon import FalconClient
    _falcon_env(monkeypatch, cloud=False)
    with pytest.raises(SystemExit) as want:
        FalconClient.create("ro")
    inp, out = tmp_path / "in.csv", tmp_path / "out.csv"
    _write_input(inp, [{"ioc_type": "hash", "ioc_value": "h1"}])
    monkeypatch.setattr("sys.argv", ["ioc-enrich.py", "--input-csv", str(inp), "--output-csv", str(out)])
    with pytest.raises(SystemExit) as got:
        await mod.main(load())
    assert got.value.code == want.value.code and "FALCON_CLOUD" in str(got.value.code)
    assert not out.exists()


async def test_char_missing_input_file_fails_before_any_client(mod, monkeypatch, tmp_path):
    from shared.config import load
    _falcon_env(monkeypatch)
    created = []
    monkeypatch.setattr("shared.platform.falcon.FalconClient.from_credentials", lambda *a, **k: created.append(1))
    monkeypatch.setattr("sys.argv", ["ioc-enrich.py", "--input-csv", str(tmp_path / "nope.csv")])
    with pytest.raises(FileNotFoundError):
        await mod.main(load())
    assert created == []


def test_char_input_csv_is_required(mod, capsys):
    with pytest.raises(SystemExit) as e:
        mod._parse_args([])
    assert e.value.code == 2
    assert "--input-csv" in capsys.readouterr().err


async def test_cli_falcon_client_is_the_ctx_client_with_ssl_verify_and_proxy(mod, monkeypatch, tmp_path):
    """One Falcon path: the CLI uses the same ctx-built Falcon client as the addon,
    so HUNT_NO_VERIFY_SSL and the proxy (cfg.proxy over HUNT_PROXY) reach the client that makes the calls."""
    from shared.config import load
    from shared.platform.falcon import FalconClient
    _falcon_env(monkeypatch)
    monkeypatch.setenv("HUNT_NO_VERIFY_SSL", "1")
    monkeypatch.setenv("HUNT_PROXY", "http://p:3128")
    built = []
    used = []

    class _OA:
        def __init__(self, **kw):
            self.kw = kw
            built.append(dict(kw))

    async def _call_raw(self, service, method, *a, **kw):
        used.append(dict(self.auth.kw))
        return {}

    async def fake(falcon, value, ioc_type):
        await falcon.call_raw("S", "m")
        return IntelResultRow.ok(ioc_value=value, ioc_type=ioc_type, malicious_confidence="low")

    monkeypatch.setattr("shared.platform.falcon.OAuth2", _OA)
    monkeypatch.setattr(FalconClient, "call_raw", _call_raw)
    monkeypatch.setattr(mod, "_enrich_indicator", fake)
    inp, out = tmp_path / "in.csv", tmp_path / "out.csv"
    _write_input(inp, [{"ioc_type": "hash", "ioc_value": "h1"}])
    cfg = load()
    cfg.proxy.https_proxy = "http://cfgp:8080"
    monkeypatch.setattr("sys.argv", ["ioc-enrich.py", "--input-csv", str(inp), "--output-csv", str(out)])
    assert await mod.main(cfg) == 0
    expected = {"client_id": "id", "client_secret": "secret", "base_url": "https://api.crowdstrike.com",
                "ssl_verify": False, "proxy": {"http": "http://cfgp:8080", "https": "http://cfgp:8080"}}
    assert len(built) == 1 and built[0] == expected      # one client: the ctx one, no throwaway
    assert used and all(u == expected for u in used)     # and it is the one that makes the calls


# ---------------------------------------------------------------------------
# run(ctx) contract, the execute() wiring and the bespoke finish= tail
# ---------------------------------------------------------------------------

async def test_ctx_platforms_declared_falcon_only_no_fallback_warning(mod, monkeypatch, tmp_path, caplog):
    import logging
    import shared.addons.cli as cli
    from shared.config import load
    from unittest.mock import AsyncMock
    _falcon_env(monkeypatch)
    _enrich_by_value(mod, monkeypatch, {})
    monkeypatch.setattr("shared.platform.falcon.FalconClient.from_credentials", lambda *a, **k: "FALCON")
    seen = []
    real = cli.AddonContext

    class _Spy:
        @staticmethod
        async def from_env(*a, **k):
            seen.append(k)
            return await real.from_env(*a, **k)

    boom = AsyncMock(side_effect=AssertionError("secrets loaded although main() was given a cfg"))
    monkeypatch.setattr(cli, "ensure_secrets_loaded", boom)
    monkeypatch.setattr(cli, "AddonContext", _Spy)
    inp = tmp_path / "in.csv"
    _write_input(inp, [{"ioc_type": "hash", "ioc_value": "h1"}])
    monkeypatch.setattr("sys.argv", ["ioc-enrich.py", "--input-csv", str(inp), "--output-csv", str(tmp_path / "o.csv")])
    with caplog.at_level(logging.WARNING):
        assert await mod.main(load()) == 0
        assert await mod.main(None) == 0          # a direct main(None) caller: still no secrets loaded
    assert [set(k["platforms"]) for k in seen] == [{"falcon"}, {"falcon"}]
    assert all(k["tier"] == "ro" and k.get("env") is None for k in seen)
    boom.assert_not_called()
    assert [r for r in caplog.records if "falling back" in r.getMessage()] == []


async def test_output_goes_through_write_enriched_not_write_results_csv(mod, monkeypatch, tmp_path):
    """The bespoke finish= tail keeps the fixed-column writer; the shim's OutputSpec path (which
    would reorder columns and prepend timestamp_utc/status/detail) is never taken."""
    import shared.addons.cli as cli
    from shared.config import load
    _falcon_env(monkeypatch)
    _enrich_by_value(mod, monkeypatch, {"h1": ("high", "ok")})
    monkeypatch.setattr("shared.platform.falcon.FalconClient.from_credentials", lambda *a, **k: "FALCON")

    def forbidden(*a, **k):
        raise AssertionError("write_results_csv must not be used by ioc-enrich")

    monkeypatch.setattr(cli, "write_results_csv", forbidden)
    written = []
    real = mod._write_enriched
    monkeypatch.setattr(mod, "_write_enriched", lambda rows, out: written.append((rows, out)) or real(rows, out))
    inp, out = tmp_path / "in.csv", tmp_path / "out.csv"
    _write_input(inp, [{"ioc_type": "hash", "ioc_value": "h1"}])
    monkeypatch.setattr("sys.argv", ["ioc-enrich.py", "--input-csv", str(inp), "--output-csv", str(out)])
    assert await mod.main(load()) == 0
    assert len(written) == 1 and written[0][1] == str(out) and written[0][0][0]["ioc_value"] == "h1"
    assert out.read_text(encoding="utf-8").splitlines()[0] == ",".join(mod._OUTPUT_COLS)


async def test_run_enriches_on_the_ctx_falcon_client_and_returns_rows(mod, monkeypatch):
    seen = []
    _enrich_by_value(mod, monkeypatch, {"h1": ("high", "ok")}, seen)
    falcon = object()

    class _Ctx:
        def client(self, name, **kw):
            assert name == "falcon"
            return falcon

    iocs = [{"ioc_type": "hash", "ioc_value": "h1", "action": "detect", "expiration_days": "9"}]
    rows = await mod.run(_Ctx(), iocs=iocs, apply_suggestion=True)
    assert seen == [(falcon, "h1", "hash")]
    assert rows[0]["action"] == "block" and rows[0]["expiration_days"] == "9"
    assert list(rows[0]) == mod._OUTPUT_COLS


async def test_run_without_falcon_raises_missing_credentials(mod):
    from shared.addons.context import AddonContext
    from shared.config import load
    from shared.errors import MissingCredentialsError
    ctx = await AddonContext.from_env(load(), env={}, platforms=("falcon",))
    with pytest.raises(MissingCredentialsError) as e:
        await mod.run(ctx, iocs=[])
    assert e.value.platform == "falcon"


@pytest.mark.parametrize("min_conf,kept", [(None, ["hi", "mid", "lo", "none"]), ("", ["hi", "mid", "lo", "none"]),
                                           ("low", ["hi", "mid", "lo"]), ("medium", ["hi", "mid"]),
                                           ("high", ["hi"])])
async def test_run_min_confidence_filter_levels(mod, monkeypatch, min_conf, kept):
    _enrich_by_value(mod, monkeypatch, {"hi": ("high", "ok"), "mid": ("medium", "ok"), "lo": ("low", "ok"),
                                        "none": ("", "ok")})

    class _Ctx:
        def client(self, name, **kw):
            return object()

    iocs = [{"ioc_type": "hash", "ioc_value": v, "action": "detect", "expiration_days": ""}
            for v in ("hi", "mid", "lo", "none")]
    rows = await mod.run(_Ctx(), iocs=iocs, min_confidence=min_conf)
    assert [r["ioc_value"] for r in rows] == kept


async def test_char_promoted_counts_exactly_the_block_suggestions(mod, monkeypatch, tmp_path, capsys):
    from shared.config import load
    _falcon_env(monkeypatch)
    _enrich_by_value(mod, monkeypatch, {"a": ("high", "ok"), "b": ("high", "ok"), "c": ("medium", "ok")})
    monkeypatch.setattr("shared.platform.falcon.FalconClient.from_credentials", lambda *a, **k: "FALCON")
    inp, out = tmp_path / "in.csv", tmp_path / "out.csv"
    _write_input(inp, [{"ioc_type": "hash", "ioc_value": v} for v in ("a", "b", "c")])
    monkeypatch.setattr("sys.argv", ["ioc-enrich.py", "--input-csv", str(inp), "--output-csv", str(out)])
    assert await mod.main(load()) == 0
    assert capsys.readouterr().out == f"3 enriched, 2 high / 1 medium / 0 low / 0 unmatched; 2 promoted to block -> {out}\n"
