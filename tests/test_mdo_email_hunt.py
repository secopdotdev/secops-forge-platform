"""Tests for investigations/mdo-email-hunt.py.

Hermetic — httpx mocked at retry_send, auth mocked. Coverage: KQL build per selector, the
escape_kql_literal injection guard, at-least-one-selector required, Results->row mapping
(verdict composition), zero-results-not-error, and the table targeting per pivot.
"""
from __future__ import annotations

import importlib.util
import sys
import types
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))


def _import_module():
    script = (
        Path(__file__).resolve().parent.parent / "investigations" / "mdo-email-hunt.py"
    )
    spec = importlib.util.spec_from_file_location("mdo_email_hunt", script)
    mod = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture(scope="module")
def mod():
    return _import_module()


def _args(**kw):
    base = {"sender": None, "recipient": None, "subject": None, "url": None,
            "sha256": None, "hours": 24, "limit": 1000}
    base.update(kw)
    return types.SimpleNamespace(**base)


class _FakeResp:
    def __init__(self, payload, status_code=200, text=""):
        self._payload = payload
        self.status_code = status_code
        self.text = text

    def json(self):
        return self._payload


# ---------------------------------------------------------------------------
# KQL construction
# ---------------------------------------------------------------------------

def test_kql_sender_base_hunt(mod):
    kql = mod._build_kql(_args(sender="evil@bad.com"))
    assert "EmailEvents | where Timestamp > ago(24h)" in kql
    assert 'SenderFromAddress =~ "evil@bad.com"' in kql
    assert 'SenderMailFromAddress =~ "evil@bad.com"' in kql
    assert "limit 1000" in kql


def test_kql_url_pivots_emailurlinfo(mod):
    kql = mod._build_kql(_args(url="phish.example"))
    assert "EmailUrlInfo" in kql
    assert "join kind=inner (EmailEvents" in kql
    assert "on NetworkMessageId" in kql


def test_kql_sha256_pivots_attachmentinfo_with_sha1(mod):
    kql = mod._build_kql(_args(sha256="abc123"))
    assert "EmailAttachmentInfo" in kql
    assert 'SHA256 =~ "abc123"' in kql
    assert 'SHA1 =~ "abc123"' in kql       # SHA256 often unpopulated -> also match SHA1


def test_kql_subject_uses_has(mod):
    kql = mod._build_kql(_args(subject="invoice"))
    assert 'Subject has "invoice"' in kql


# ---------------------------------------------------------------------------
# SECURITY — the injection guard
# ---------------------------------------------------------------------------

def test_kql_injection_guard_escapes_quotes(mod):
    # A subject carrying a double-quote + KQL breakout payload must be escaped.
    kql = mod._build_kql(_args(subject='x" | union *'))
    assert 'x\\" | union *' in kql          # the " is escaped (\\")
    assert 'has "x" | union *"' not in kql   # the raw breakout form must NOT appear


# ---------------------------------------------------------------------------
# Mapping
# ---------------------------------------------------------------------------

def test_map_email_verdict_and_threats(mod):
    row = mod._map_email({
        "NetworkMessageId": "n1", "Timestamp": "2026-06-06T01:00:00Z",
        "SenderFromAddress": "evil@bad.com", "RecipientEmailAddress": "a@corp", "Subject": "hi",
        "DeliveryAction": "Blocked", "LatestDeliveryLocation": "Quarantine",
        "ThreatTypes": "Phish", "DetectionMethods": "UrlReputation",
    })
    assert row.network_message_id == "n1"
    assert row.sender == "evil@bad.com"
    assert row.verdict == "Blocked / Quarantine"
    assert row.threat_types == "Phish (UrlReputation)"
    assert row.status == "ok"


def test_map_email_partial_verdict(mod):
    row = mod._map_email({"NetworkMessageId": "n2", "DeliveryAction": "Delivered"})
    assert row.verdict == "Delivered"       # no location -> no " / "


# ---------------------------------------------------------------------------
# Collection
# ---------------------------------------------------------------------------

async def test_hunt_maps_results(mod):
    from shared.platform.defender import DefenderClient
    defender = MagicMock(spec=DefenderClient)
    defender.run_hunting_query = AsyncMock(return_value=[
        {"NetworkMessageId": "n1", "SenderFromAddress": "e@b"}
    ])
    rows = await mod._hunt(defender, "kql")
    assert rows[0].network_message_id == "n1"


async def test_hunt_zero_results_not_error(mod):
    from shared.platform.defender import DefenderClient
    defender = MagicMock(spec=DefenderClient)
    defender.run_hunting_query = AsyncMock(return_value=[])
    rows = await mod._hunt(defender, "kql")
    assert rows == []                       # zero hits is not an error


async def test_hunt_non_2xx_error_row(mod):
    from shared.platform.defender import DefenderClient
    defender = MagicMock(spec=DefenderClient)
    defender.run_hunting_query = AsyncMock(side_effect=Exception("Forbidden"))
    rows = await mod._hunt(defender, "kql")
    assert rows[0].status == "error"


# ---------------------------------------------------------------------------
# CLI validation
# ---------------------------------------------------------------------------

def test_at_least_one_selector_required(mod):
    with pytest.raises(SystemExit):
        mod._parse_args([])                 # no selectors -> argparse error -> SystemExit


# ---------------------------------------------------------------------------
# Smoke test
# ---------------------------------------------------------------------------

def test_smoke_help(mod):
    """Verify script's argument parser responds to --help."""
    with pytest.raises(SystemExit) as exc_info:
        mod._parse_args(["--help"])
    # argparse exits with 0 when --help is requested
    assert exc_info.value.code == 0


# ---------------------------------------------------------------------------
# Characterization: CLI flags, CSV bytes, summary line, exit codes,
# client construction (base/scope), missing-credential text. Passes on the pre-reshape
# code AND the reshaped code.
# ---------------------------------------------------------------------------

import re as _re

_ENV_KEYS = (
    "DEFENDER_RO_CLIENT_ID", "DEFENDER_RO_CLIENT_SECRET", "DEFENDER_RW_CLIENT_ID",
    "DEFENDER_RW_CLIENT_SECRET", "DEFENDER_TENANT_ID", "AZURE_TENANT_ID", "DEFENDER_BASE_URL",
    "DEFENDER_VULN_SCOPE",
)
_AH_ROW = {
    "NetworkMessageId": "nmid-1", "Timestamp": "2026-01-02T03:04:05Z",
    "SenderFromAddress": "evil@bad.com", "RecipientEmailAddress": "v@corp.com",
    "Subject": "Urgent", "Url": "http://x", "DeliveryAction": "Blocked",
    "LatestDeliveryLocation": "Quarantine", "ThreatTypes": "Phish", "DetectionMethods": "URL detonation",
}


def _live_env(monkeypatch, *, creds=True):
    for k in _ENV_KEYS:
        monkeypatch.delenv(k, raising=False)
    if creds:
        monkeypatch.setenv("DEFENDER_TENANT_ID", "t")
        monkeypatch.setenv("DEFENDER_RO_CLIENT_ID", "c")
        monkeypatch.setenv("DEFENDER_RO_CLIENT_SECRET", "s")
    # msal does OIDC discovery in its constructor; keep the test offline
    monkeypatch.setattr("msal.ConfidentialClientApplication", lambda *a, **k: MagicMock(name="msal-app"))


def _fake_ah(monkeypatch, *, results=None, exc=None):
    from shared.platform.defender import DefenderClient
    seen = []

    async def run_hunting_query(self, kql):
        seen.append({"kql": kql, "base": self._base, "scope": self._scope, "cls": type(self)})
        if exc:
            raise exc
        return list(results if results is not None else [_AH_ROW])

    monkeypatch.setattr(DefenderClient, "run_hunting_query", run_hunting_query)
    return seen


def test_char_help_flags(mod, capsys):
    with pytest.raises(SystemExit) as e:
        mod._parse_args(["--help"])
    assert e.value.code == 0
    out = " ".join(capsys.readouterr().out.split())
    for frag in (
        "Hunt Defender for Office 365 email via Advanced Hunting (read-only).",
        "--sender SENDER", "Sender address (SenderFromAddress or SenderMailFromAddress)",
        "--recipient RECIPIENT", "--subject SUBJECT", "--url URL", "--sha256 SHA256",
        "--hours HOURS", "Look-back window (default 24)", "--limit LIMIT", "Row cap (default 1000)",
        "--output-csv PATH", "Override output CSV path",
    ):
        assert frag in out


async def test_char_main_csv_bytes_summary_and_query(mod, monkeypatch, tmp_path, capsys):
    from shared.config import load
    _live_env(monkeypatch)
    seen = _fake_ah(monkeypatch)
    out_csv = tmp_path / "o.csv"
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("sys.argv", ["mdo-email-hunt.py", "--sender", "evil@bad.com", "--hours", "72",
                                     "--limit", "50", "--output-csv", str(out_csv)])
    assert await mod.main(load()) == 0
    assert len(seen) == 1
    assert seen[0]["kql"] == mod._build_kql(_args(sender="evil@bad.com", hours=72, limit=50))
    got = _re.sub(r"(?m)^\d{4}-\d{2}-\d{2}T[^,]*", "<TS>", out_csv.read_text(encoding="utf-8"))
    assert got.replace("\r\n", "\n") == (
        "timestamp_utc,status,detail,network_message_id,timestamp_utc_event,sender,recipient,subject,"
        "url,verdict,threat_types\n"
        "<TS>,ok,,nmid-1,2026-01-02T03:04:05Z,evil@bad.com,v@corp.com,Urgent,http://x,"
        "Blocked / Quarantine,Phish (URL detonation)\n"
    )
    assert capsys.readouterr().out == f"Wrote 1 row(s) (1 ok, 0 error) -> {out_csv}\n"


async def test_char_main_error_row_exit1(mod, monkeypatch, tmp_path, capsys):
    from shared.config import load
    _live_env(monkeypatch)
    _fake_ah(monkeypatch, exc=RuntimeError("Forbidden"))
    out_csv = tmp_path / "o.csv"
    monkeypatch.setattr("sys.argv", ["mdo-email-hunt.py", "--subject", "x", "--output-csv", str(out_csv)])
    assert await mod.main(load()) == 1
    assert capsys.readouterr().out == f"Wrote 1 row(s) (0 ok, 1 error) -> {out_csv}\n"
    assert "AH error: Forbidden" in out_csv.read_text(encoding="utf-8")


async def test_char_main_zero_results_writes_header_only_exit0(mod, monkeypatch, tmp_path, capsys):
    from shared.config import load
    _live_env(monkeypatch)
    _fake_ah(monkeypatch, results=[])
    out_csv = tmp_path / "o.csv"
    monkeypatch.setattr("sys.argv", ["mdo-email-hunt.py", "--url", "phish.example", "--output-csv", str(out_csv)])
    assert await mod.main(load()) == 0
    assert capsys.readouterr().out == f"Wrote 0 row(s) (0 ok, 0 error) -> {out_csv}\n"


@pytest.mark.parametrize("scope_env,base_env", [(None, None), ("https://vs.test/.default", "https://base.test")])
async def test_char_client_honours_base_and_scope_env(mod, monkeypatch, tmp_path, scope_env, base_env):
    """Note 7: DefenderClient.from_env honoured DEFENDER_BASE_URL / DEFENDER_VULN_SCOPE; so does the CLI."""
    from shared.config import load
    from shared.platform.defender import DefenderClient
    _live_env(monkeypatch)
    if scope_env:
        monkeypatch.setenv("DEFENDER_VULN_SCOPE", scope_env)
    if base_env:
        monkeypatch.setenv("DEFENDER_BASE_URL", base_env)
    seen = _fake_ah(monkeypatch)
    monkeypatch.setattr("sys.argv", ["mdo-email-hunt.py", "--sender", "a@b", "--output-csv", str(tmp_path / "o.csv")])
    assert await mod.main(load()) == 0
    assert seen[0]["cls"] is DefenderClient
    assert seen[0]["base"] == (base_env or DefenderClient._base)
    assert seen[0]["scope"] == (scope_env or DefenderClient._scope)


async def test_char_missing_credentials_exit_text_is_from_env_text(mod, monkeypatch, tmp_path):
    from shared.config import load
    from shared.platform.defender import DefenderClient
    _live_env(monkeypatch, creds=False)
    cfg = load()
    with pytest.raises(SystemExit) as want:
        DefenderClient.from_env(cfg)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("sys.argv", ["mdo-email-hunt.py", "--sender", "a@b"])
    with pytest.raises(SystemExit) as got:
        await mod.main(cfg)
    assert got.value.code == want.value.code and "No complete credential pair" in str(got.value.code)
    assert list(tmp_path.iterdir()) == []


async def test_char_missing_tenant_exit_text_is_from_env_text(mod, monkeypatch, tmp_path):
    from shared.config import load
    from shared.platform.defender import DefenderClient
    _live_env(monkeypatch, creds=False)
    monkeypatch.setenv("DEFENDER_RO_CLIENT_ID", "c")
    monkeypatch.setenv("DEFENDER_RO_CLIENT_SECRET", "s")
    cfg = load()
    with pytest.raises(SystemExit) as want:
        DefenderClient.from_env(cfg)
    monkeypatch.setattr("sys.argv", ["mdo-email-hunt.py", "--sender", "a@b"])
    with pytest.raises(SystemExit) as got:
        await mod.main(cfg)
    assert got.value.code == want.value.code
    assert list(tmp_path.iterdir()) == []


async def test_char_selector_error_precedes_any_client(mod, monkeypatch, capsys):
    from shared.config import load
    _live_env(monkeypatch, creds=False)
    monkeypatch.setattr("sys.argv", ["mdo-email-hunt.py", "--hours", "3"])
    with pytest.raises(SystemExit) as e:
        await mod.main(load())
    assert e.value.code == 2
    assert "at least one of --sender/--recipient/--subject/--url/--sha256 is required" in capsys.readouterr().err


# ---------------------------------------------------------------------------
# run(ctx) contract and the execute() wiring
# ---------------------------------------------------------------------------

async def test_ctx_platforms_declared_defender_only_no_fallback_warning(mod, monkeypatch, tmp_path, caplog):
    import logging
    import shared.addons.cli as cli
    from shared.config import load
    _live_env(monkeypatch)
    _fake_ah(monkeypatch)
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
    monkeypatch.setattr("sys.argv", ["mdo-email-hunt.py", "--sender", "a@b", "--output-csv", str(tmp_path / "o.csv")])
    with caplog.at_level(logging.WARNING):
        assert await mod.main(load()) == 0
    assert len(seen) == 1 and set(seen[0]["platforms"]) == {"defender"} and seen[0]["tier"] == "ro"
    assert seen[0].get("env") is None            # live: the environment, not an offline context
    boom.assert_not_called()
    assert [r for r in caplog.records if "falling back" in r.getMessage()] == []


async def test_run_without_defender_raises_missing_credentials(mod):
    from shared.addons.context import AddonContext
    from shared.config import load
    from shared.errors import MissingCredentialsError
    ctx = await AddonContext.from_env(load(), env={}, platforms=("defender",))
    with pytest.raises(MissingCredentialsError) as e:
        await mod.run(ctx, sender="a@b")
    assert e.value.platform == "defender"


async def test_run_without_selectors_returns_empty_before_touching_a_client(mod):
    class _Ctx:
        def client(self, name, **kw):
            raise AssertionError("no client for an unbounded hunt")

    assert await mod.run(_Ctx()) == []
    assert await mod.run(_Ctx(), sender="", recipient="", subject="", url="", sha256="") == []


async def test_run_uses_ctx_client_unchanged_when_no_env_override(mod, monkeypatch):
    from shared.platform.defender import DefenderClient
    for k in ("DEFENDER_BASE_URL", "DEFENDER_VULN_SCOPE"):
        monkeypatch.delenv(k, raising=False)
    seen = []

    async def fake_hunt(client, kql):
        seen.append(client)
        return [mod._map_email(_AH_ROW)]

    monkeypatch.setattr(mod, "_hunt", fake_hunt)
    monkeypatch.setattr(DefenderClient, "from_app", classmethod(
        lambda cls, *a, **k: (_ for _ in ()).throw(AssertionError("no scoped copy without an override"))))
    client = MagicMock(name="ctx-defender")

    class _Ctx:
        def client(self, name, **kw):
            assert name == "defender"
            return client

    rows = await mod.run(_Ctx(), sender="a@b")
    assert seen == [client] and rows[0]["network_message_id"] == "nmid-1"
    client.aclose.assert_not_called()          # the shared ctx client is not ours to close


@pytest.mark.parametrize("env", [
    {"DEFENDER_BASE_URL": "https://b.test"},
    {"DEFENDER_VULN_SCOPE": "https://s.test/.default"},
    {"DEFENDER_BASE_URL": "https://b.test", "DEFENDER_VULN_SCOPE": "https://s.test/.default"},
    {"DEFENDER_BASE_URL": ""},
    {"DEFENDER_VULN_SCOPE": ""},
])
async def test_run_builds_a_closed_scoped_copy_when_env_override_is_set(mod, monkeypatch, env):
    """Note 7: DEFENDER_BASE_URL / DEFENDER_VULN_SCOPE reach DefenderClient.from_app as base= /
    scope= (an empty value is passed through, as from_env's os.environ.get did); the copy is
    built on the ctx client's MSAL app and closed afterwards."""
    from shared.platform.defender import DefenderClient
    for k in ("DEFENDER_BASE_URL", "DEFENDER_VULN_SCOPE"):
        monkeypatch.delenv(k, raising=False)
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    built = {}

    class _Scoped:
        closed = False

        async def aclose(self):
            self.closed = True

    scoped = _Scoped()

    def fake_from_app(cls, cfg, app, *, scope=None, base=None):
        built.update(cfg=cfg, app=app, scope=scope, base=base)
        return scoped

    seen = []

    async def fake_hunt(client, kql):
        seen.append(client)
        return []

    monkeypatch.setattr(DefenderClient, "from_app", classmethod(fake_from_app))
    monkeypatch.setattr(mod, "_hunt", fake_hunt)
    cfg = object()
    base_client = types.SimpleNamespace(app="the-app")

    class _Ctx:
        def __init__(self):
            self.cfg = cfg

        def client(self, name, **kw):
            return base_client

    await mod.run(_Ctx(), sender="a@b")
    assert built == {"cfg": cfg, "app": "the-app", "scope": env.get("DEFENDER_VULN_SCOPE"),
                     "base": env.get("DEFENDER_BASE_URL")}
    assert seen == [scoped] and scoped.closed is True


async def test_run_closes_the_scoped_copy_when_the_hunt_raises(mod, monkeypatch):
    from shared.platform.defender import DefenderClient
    monkeypatch.setenv("DEFENDER_BASE_URL", "https://b.test")

    class _Scoped:
        closed = False

        async def aclose(self):
            self.closed = True

    scoped = _Scoped()
    monkeypatch.setattr(DefenderClient, "from_app", classmethod(lambda cls, *a, **k: scoped))

    async def boom(client, kql):
        raise RuntimeError("hunt boom")

    monkeypatch.setattr(mod, "_hunt", boom)

    class _Ctx:
        cfg = object()

        def client(self, name, **kw):
            return types.SimpleNamespace(app="a")

    with pytest.raises(RuntimeError, match="hunt boom"):
        await mod.run(_Ctx(), sender="a@b")
    assert scoped.closed is True


async def test_run_params_reach_the_query_and_empty_selectors_are_dropped(mod, monkeypatch):
    for k in ("DEFENDER_BASE_URL", "DEFENDER_VULN_SCOPE"):
        monkeypatch.delenv(k, raising=False)
    seen = []

    async def fake_hunt(client, kql):
        seen.append(kql)
        return []

    monkeypatch.setattr(mod, "_hunt", fake_hunt)

    class _Ctx:
        def client(self, name, **kw):
            return MagicMock()

    await mod.run(_Ctx(), sender="", recipient="r@x.y", subject="s", url="", sha256="", hours=5, limit=7)
    assert seen == [mod._build_kql(_args(recipient="r@x.y", subject="s", hours=5, limit=7))]
    assert "ago(5h)" in seen[0] and "limit 7" in seen[0] and "SenderFromAddress =~" not in seen[0]
