"""MSAL adapter, skip reasons and the post-unlock hook for SPN discovery: no secret or token ever
leaves memory, the unlock is never delayed, discovery never touches the health checks."""
from __future__ import annotations

import ast
import asyncio
import json
import logging
import types
from pathlib import Path

import pytest
import requests

from shared.platform import spn_discovery as sd

ROOT = Path(__file__).resolve().parent.parent
C1, C2 = "11111111-aaaa-4aaa-8aaa-000000000001", "11111111-aaaa-4aaa-8aaa-000000000002"
T1, T2 = "22222222-bbbb-4bbb-8bbb-000000000001", "22222222-bbbb-4bbb-8bbb-000000000002"
SECRET = "canary-secret-value-not-real"
RESEARCH = ROOT / "docs" / "api-permissions.md"


@pytest.fixture(autouse=True)
def _no_config_file(monkeypatch):
    """tests/conftest.py already points sd.state_path() at a per-test temp file and resets the session."""
    monkeypatch.setattr("shared.config.load", lambda *a, **k: object())


# ── client set, tiers, skip reasons ──────────────────────────────────────────

def test_prefixes_are_the_registry_entra_set_without_falcon_or_the_packager_app():
    p = sd.entra_spn_prefixes()
    assert isinstance(p, tuple) and set(p) == set(sd._PREFIX_TIER)
    assert {"DEFENDER_RO", "DEFENDER_RW", "SENTINEL_RO", "GRAPH_RO", "GRAPH_RW", "MAIL", "SENTINEL_DEST_RW"} == set(p)
    assert not any(x.startswith(("FALCON", "ARM")) for x in p)
    assert set(sd._registry_prefixes("falcon")) == set(sd._FALCON_TIER)


def test_tier_map_matches_the_credential_rows_bundle_column():
    text = RESEARCH.read_text(encoding="utf-8").split("## Credential rows", 1)[1].split("\n## ", 1)[0]
    rows = {}
    for line in text.splitlines():
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if len(cells) >= 3 and cells[0] and not cells[0].startswith(("credential", "---")):
            rows.setdefault(cells[0], (cells[1], cells[2]))
    for prefix, tier in {**sd._PREFIX_TIER, **sd._FALCON_TIER}.items():
        assert rows[prefix][0] == tier, prefix
    for prefix in sd._PREFIX_TIER:
        assert rows[prefix][1] == "entra", prefix
    assert rows["ARM_CLIENT_ID"] == ("packager", "packaging")


def test_spn_credentials_cover_ro_and_rw_and_skip_falcon_and_unpaired_ids():
    env = {"DEFENDER_RO_CLIENT_ID": C1.upper(), "DEFENDER_RO_CLIENT_SECRET": SECRET,
           "GRAPH_RW_CLIENT_ID": C2, "GRAPH_RW_CLIENT_SECRET": "s2",
           "GRAPH_RO_CLIENT_ID": "id-without-secret", "FALCON_RO_CLIENT_ID": "x", "FALCON_RO_CLIENT_SECRET": "y",
           "ARM_CLIENT_ID": "arm-id", "ARM_CLIENT_SECRET": "arm-secret"}
    assert sd.spn_credentials(env) == {C1: SECRET, C2: "s2"}
    assert sd.spn_credentials(env, packager=True) == {C1: SECRET, C2: "s2", "arm-id": "arm-secret"}


def test_skip_reasons_name_public_falcon_and_locked_tiers_and_never_a_value():
    env = {"DEFENDER_RO_CLIENT_ID": C1, "DEFENDER_RO_CLIENT_SECRET": SECRET,
           "FALCON_RO_CLIENT_ID": "fid", "FALCON_RO_CLIENT_SECRET": "fsecret",
           "AZURE_CLIENT_ID": "public-guid", "ARM_CLIENT_ID": "arm-guid"}
    r = sd.spn_skip_reasons(env)
    assert r == {"AZURE_CLIENT_ID": "public client", "ARM_CLIENT_ID": "public client",
                 "FALCON_RO": "not an Entra app",
                 "DEFENDER_RW": "tier locked", "GRAPH_RW": "tier locked", "SENTINEL_DEST_RW": "tier locked"}
    assert "public-guid" not in "".join(sd.skip_lines(r)) and SECRET not in "".join(sd.skip_lines(r))
    assert "skipped AZURE_CLIENT_ID: public client, no secret (interactive sign-in only)" in sd.skip_lines(r)
    assert "skipped FALCON_RO: not an Entra app" in sd.skip_lines(r)
    assert sd.spn_skip_reasons({}) == {p: "tier locked" for p in sd.entra_spn_prefixes()}


def test_a_locked_tier_is_skipped_then_attempted_after_its_unlock():     # T8
    ro_env = {"DEFENDER_RO_CLIENT_ID": C1, "DEFENDER_RO_CLIENT_SECRET": SECRET}
    assert sd.spn_skip_reasons(ro_env)["DEFENDER_RW"] == "tier locked"
    both = {**ro_env, "DEFENDER_RW_CLIENT_ID": C2, "DEFENDER_RW_CLIENT_SECRET": "s2"}
    assert "DEFENDER_RW" not in sd.spn_skip_reasons(both) and sd.spn_credentials(both) == {C1: SECRET, C2: "s2"}


# ── AADSTS extraction ────────────────────────────────────────────────────────

@pytest.mark.parametrize("result,code", [
    ({"error": "unauthorized_client", "error_codes": [700016]}, 700016),
    ({"error": "invalid_client", "error_description": "AADSTS7000215: Invalid client secret provided."}, 7000215),
    ({"error": "x", "error_description": "no code here"}, None),
    ({}, None),
])
def test_aadsts_extraction(result, code):
    assert sd.aadsts_from_result(result) == code


# ── adapter ──────────────────────────────────────────────────────────────────

class _FakeApp:
    def __init__(self, outcome):
        self.outcome = outcome

    def acquire_token_for_client(self, scopes):
        assert scopes == [sd.DISCOVERY_SCOPE]
        if isinstance(self.outcome, BaseException):
            raise self.outcome
        return self.outcome


async def _attempt_with(monkeypatch, outcome):
    built = []

    def factory(tenant, client_id, secret, cfg, **_kw):
        built.append((tenant, client_id, secret))
        return _FakeApp(outcome)

    monkeypatch.setattr("shared.auth.get_confidential_app_ephemeral", factory)
    return await sd.make_msal_attempt({C1: SECRET}, cfg=None)(C1, T1), built


async def test_attempt_success_uses_the_ephemeral_app(monkeypatch):
    out, built = await _attempt_with(monkeypatch, {"access_token": "header.payload.sig"})
    assert out == (True, None) and built == [(T1, C1, SECRET)]


async def test_attempt_error_dict(monkeypatch):
    out, _ = await _attempt_with(monkeypatch, {"error": "unauthorized_client", "error_codes": [700016]})
    assert out == (False, 700016)


async def test_attempt_construction_error_keeps_only_the_code(monkeypatch):
    out, _ = await _attempt_with(monkeypatch, ValueError(f"AADSTS90002: Tenant not found {SECRET}"))
    assert out == (False, 90002)


async def test_attempt_with_no_code_in_the_exception_is_no_code(monkeypatch):
    out, _ = await _attempt_with(monkeypatch, ValueError("boom"))
    assert out == (False, None)


@pytest.mark.parametrize("exc,throttled", [
    (requests.exceptions.ReadTimeout(), False), (requests.exceptions.ConnectionError(), False),
    (TimeoutError(), False), (RuntimeError("HTTP Error: 503"), False), (RuntimeError("HTTP Error: 500"), False),
    (ConnectionError(), False), (asyncio.TimeoutError(), False)])   # HTTP 429 is driven through real msal below
async def test_attempt_network_failures_raise_transient(monkeypatch, exc, throttled):
    with pytest.raises(sd.TransientAttempt) as ei:
        await _attempt_with(monkeypatch, exc)
    assert ei.value.throttled is throttled and SECRET not in str(ei.value)


# ── real msal path: Authority + acquire_token_for_client over a fake HTTP session (no network) ──

class _Resp:
    def __init__(self, status, text):
        self.status_code, self.text, self.headers, self.content = status, text, {}, text.encode()

    def raise_for_status(self):
        if self.status_code >= 400:
            raise requests.exceptions.HTTPError(f"{self.status_code} Client Error")


def _route_msal_http(monkeypatch, *, disco=(200, None), token=None):
    """msal's own requests (OIDC discovery, instance metadata, token endpoint) answered locally with
    only the status and body given here. No request is sent anywhere."""
    def fake_request(self, method, url, *a, **kw):
        if "openid-configuration" in url:
            status, body = disco
            if status == 200:
                return _Resp(200, json.dumps({
                    "authorization_endpoint": f"https://login.microsoftonline.com/{T1}/oauth2/v2.0/authorize",
                    "token_endpoint": f"https://login.microsoftonline.com/{T1}/oauth2/v2.0/token",
                    "issuer": f"https://login.microsoftonline.com/{T1}/v2.0"}))
            return _Resp(status, body)
        if "/discovery/instance" in url:
            return _Resp(200, json.dumps({"metadata": [], "tenant_discovery_endpoint": ""}))
        if "/oauth2/v2.0/token" in url:
            return _Resp(*(token or (200, json.dumps({"access_token": "h.p.s", "token_type": "Bearer"}))))
        raise AssertionError("unrouted request in test: " + url.split("?")[0][-60:])
    monkeypatch.setattr(requests.Session, "request", fake_request)
    # this helper answers msal's own HTTP locally, so the real discovery code runs (the autouse stub would hide the cases)
    import msal
    import msal.authority
    from tests.conftest import REAL_INSTANCE_METADATA, REAL_TENANT_DISCOVERY
    monkeypatch.setattr(msal.authority, "tenant_discovery", REAL_TENANT_DISCOVERY)
    monkeypatch.setattr(msal.ClientApplication, "_get_instance_metadata", REAL_INSTANCE_METADATA)


async def _real_attempt(monkeypatch, **routes):
    _route_msal_http(monkeypatch, **routes)
    return await sd.make_msal_attempt({C1: SECRET}, cfg=None)(C1, T1)


@pytest.mark.parametrize("status", [408, 500, 503])
async def test_real_oidc_discovery_408_and_5xx_are_transient(monkeypatch, status):
    with pytest.raises(sd.TransientAttempt) as ei:
        await _real_attempt(monkeypatch, disco=(status, "<html>busy</html>"))
    assert ei.value.throttled is False and SECRET not in str(ei.value)


async def test_real_oidc_discovery_429_is_throttled_transient(monkeypatch):
    with pytest.raises(sd.TransientAttempt) as ei:
        await _real_attempt(monkeypatch, disco=(429, "<html>throttled</html>"))
    assert ei.value.throttled is True and SECRET not in str(ei.value)


async def test_real_oidc_discovery_400_keeps_only_the_aadsts_code(monkeypatch):
    body = json.dumps({"error": "invalid_tenant", "error_description": "AADSTS90002: Tenant not found. " + SECRET})
    assert await _real_attempt(monkeypatch, disco=(400, body)) == (False, 90002)


async def test_real_oidc_discovery_404_is_non_transient(monkeypatch):
    assert await _real_attempt(monkeypatch, disco=(404, "<html>not found</html>")) == (False, None)


async def test_real_token_503_is_transient(monkeypatch):
    with pytest.raises(sd.TransientAttempt) as ei:
        await _real_attempt(monkeypatch, token=(503, "<html>unavailable</html>"))
    assert ei.value.throttled is False


async def test_real_token_429_json_body_is_throttled_transient(monkeypatch):
    body = json.dumps({"error": "temporarily_unavailable", "error_codes": [90006],
                       "error_description": "AADSTS90006: service busy BODY-MARKER-JSON"})
    with pytest.raises(sd.TransientAttempt) as ei:
        await _real_attempt(monkeypatch, token=(429, body))
    assert ei.value.throttled is True and "BODY-MARKER-JSON" not in str(ei.value)


async def test_real_token_429_html_body_is_throttled_transient(monkeypatch):
    with pytest.raises(sd.TransientAttempt) as ei:
        await _real_attempt(monkeypatch, token=(429, "<html>Too Many Requests BODY-MARKER-HTML</html>"))
    assert ei.value.throttled is True and "BODY-MARKER-HTML" not in str(ei.value)


def test_ephemeral_app_passes_http_client_only_when_given(monkeypatch):
    from shared import auth
    seen = []
    monkeypatch.setattr(auth.msal, "ConfidentialClientApplication",
                        lambda client_id, **kwargs: seen.append((client_id, kwargs)) or types.SimpleNamespace())
    auth.get_confidential_app_ephemeral(T1, C1, SECRET, None)                    # default: call unchanged
    sentinel = object()
    auth.get_confidential_app_ephemeral(T1, C1, SECRET, None, http_client=sentinel)
    default_call, given_call = seen
    assert default_call[0] == C1
    assert set(default_call[1]) == {"authority", "client_credential", "token_cache"}
    assert given_call[1]["http_client"] is sentinel


def test_recording_session_mirrors_msal_default_transport_and_keeps_only_statuses():
    statuses: list = []
    session = sd._recording_session(statuses)
    assert session.verify is True and not session.proxies              # msal's own default: verify=True, no proxy
    assert session.get_adapter("https://login.microsoftonline.com").max_retries.total == 1   # msal: HTTPAdapter(max_retries=1)
    assert session.get_adapter("http://login.microsoftonline.com").max_retries.total == 1

    class _Resp:
        status_code = 429
        text = "BODY-MARKER-NEVER-KEPT"
    session.send = lambda prep, **kw: _Resp()                           # no network: request() still records the status
    session.get("https://login.microsoftonline.com/x/token")
    assert statuses == [429] and all(isinstance(s, int) for s in statuses)


async def test_attempt_oauth_temporarily_unavailable_is_transient(monkeypatch):
    with pytest.raises(sd.TransientAttempt):
        await _attempt_with(monkeypatch, {"error": "temporarily_unavailable"})


async def test_unknown_client_is_not_attempted(monkeypatch):
    monkeypatch.setattr("shared.auth.get_confidential_app_ephemeral", lambda *a, **_kw: pytest.fail("no app for unknown id"))
    assert await sd.make_msal_attempt({}, cfg=None)(C1, T1) == (False, None)


# ── run_after_unlock ─────────────────────────────────────────────────────────

def _infos(caplog):
    return [r.getMessage() for r in caplog.records if r.name == "shared.platform.spn_discovery"]


def _info_records(caplog):
    """Every INFO record from the discovery logger (the count the one-summary-line rule is judged by)."""
    return [r for r in caplog.records if r.name == "shared.platform.spn_discovery" and r.levelno == logging.INFO]


async def test_run_after_unlock_logs_one_summary_and_writes_no_secret(monkeypatch, caplog):
    env = {"AZURE_TENANT_IDS": f"{T1},{T2}", "DEFENDER_RO_CLIENT_ID": C1, "DEFENDER_RO_CLIENT_SECRET": SECRET,
           "FALCON_RO_CLIENT_ID": "fid", "FALCON_RO_CLIENT_SECRET": "fsecret", "AZURE_CLIENT_ID": "public-guid"}
    outcomes = {T1: {"access_token": "a.b.c"}, T2: {"error": "x", "error_codes": [700016]}}
    monkeypatch.setattr("shared.auth.get_confidential_app_ephemeral",
                        lambda tenant, cid, secret, cfg, **_kw: _FakeApp(outcomes[tenant]))
    with caplog.at_level(logging.INFO):
        await sd.run_after_unlock("ro", env)
    text = sd.state_path().read_text(encoding="utf-8")
    assert SECRET not in text and SECRET not in caplog.text and "a.b.c" not in text and "fsecret" not in caplog.text
    lines = [r.getMessage() for r in _info_records(caplog)]
    assert len(lines) == 1 and lines[0].startswith("spn discovery after ro unlock")
    assert "2 pair(s): 1 ok, 1 absent, 0 error (0 transient)" in lines[0]
    assert "AZURE_CLIENT_ID (public client)" in lines[0] and "FALCON_RO (not an Entra app)" in lines[0]
    assert "DEFENDER_RW (tier locked)" in lines[0] and "public-guid" not in lines[0]


async def test_each_unlock_attempts_only_what_is_new_plus_transient_pairs(monkeypatch):    # transient pairs
    calls = []

    def factory(tenant, cid, secret, cfg, **_kw):
        calls.append((cid, tenant))
        return _FakeApp({"error": "x", "error_codes": [90006]} if cid == C1 else {"access_token": "a.b.c"})

    monkeypatch.setattr("shared.auth.get_confidential_app_ephemeral", factory)
    ro = {"AZURE_TENANT_IDS": T1, "DEFENDER_RO_CLIENT_ID": C1, "DEFENDER_RO_CLIENT_SECRET": SECRET}
    rw = {**ro, "DEFENDER_RW_CLIENT_ID": C2, "DEFENDER_RW_CLIENT_SECRET": "s2"}
    await sd.run_after_unlock("ro", ro)
    assert calls == [(C1, T1)]
    calls.clear()
    await sd.run_after_unlock("rw", rw)                       # RW pair new; RO pair transient -> retried
    assert sorted(calls) == [(C1, T1), (C2, T1)]
    calls.clear()
    await sd.run_after_unlock("rw", rw)                       # unlock again: only the transient pair
    assert calls == [(C1, T1)]


async def test_run_after_unlock_with_nothing_to_attempt_logs_one_line(caplog):
    with caplog.at_level(logging.INFO):
        await sd.run_after_unlock("ro", {"AZURE_TENANT_IDS": T1})
    lines = [r.getMessage() for r in _info_records(caplog)]
    assert len(lines) == 1 and "nothing attempted (no Entra app credentials loaded)" in lines[0]


async def test_run_after_unlock_never_raises(monkeypatch, caplog):
    monkeypatch.setattr(sd, "spn_credentials", lambda env: (_ for _ in ()).throw(RuntimeError(SECRET)))
    with caplog.at_level(logging.WARNING):
        await sd.run_after_unlock("ro", {"AZURE_TENANT_IDS": T1})
        await sd.run_after_unlock("nope", {})
    assert "spn discovery skipped: RuntimeError" in caplog.text and "spn discovery skipped: ValueError" in caplog.text
    assert SECRET not in caplog.text


# ── one summary line, labels, ARM, unmapped prefixes, duplicate ids, off-loop read ──

@pytest.mark.parametrize("scenario", ["normal", "unreadable", "corrupt", "save_failure"])
async def test_exactly_one_info_line_per_run_on_every_path(monkeypatch, caplog, scenario):
    env = {"AZURE_TENANT_IDS": T1, "DEFENDER_RO_CLIENT_ID": C1, "DEFENDER_RO_CLIENT_SECRET": SECRET}
    path = sd.state_path()
    if scenario == "unreadable":
        path.mkdir()                                       # a directory where the state file goes: unreadable, no copy
    elif scenario == "corrupt":
        path.write_text("{not json", encoding="utf-8")     # quarantined copy plus the carried-forward notice
    elif scenario == "save_failure":
        def _lock_busy(lock_path, timeout_s):
            raise TimeoutError("state file lock not acquired")
        monkeypatch.setattr(sd, "_file_lock", _lock_busy)
    monkeypatch.setattr("shared.auth.get_confidential_app_ephemeral",
                        lambda tenant, cid, secret, cfg, **_kw: _FakeApp({"access_token": "a.b.c"}))
    with caplog.at_level(logging.INFO):
        await sd.run_after_unlock("ro", env)
    infos = [r.getMessage() for r in _info_records(caplog)]
    assert len(infos) == 1 and infos[0].startswith("spn discovery after ro unlock"), infos


async def test_all_tenants_hint_names_the_env_label_not_the_client_id(monkeypatch, caplog):
    env = {"AZURE_TENANT_IDS": f"{T1},{T2}", "DEFENDER_RO_CLIENT_ID": C1, "DEFENDER_RO_CLIENT_SECRET": SECRET}
    monkeypatch.setattr("shared.auth.get_confidential_app_ephemeral",
                        lambda tenant, cid, secret, cfg, **_kw: _FakeApp({"error": "x", "error_codes": [700016]}))
    with caplog.at_level(logging.INFO):
        await sd.run_after_unlock("ro", env)
    (info,) = [r.getMessage() for r in _info_records(caplog)]
    assert "client DEFENDER_RO absent from all 2 tenants: check its id" in info
    assert C1 not in info


async def test_arm_with_a_secret_is_a_visible_skip_and_is_never_attempted_by_the_unlock(monkeypatch, caplog):
    arm_id, arm_secret = "arm-guid-xyz", "arm-secret-xyz"
    env = {"AZURE_TENANT_IDS": T1, "DEFENDER_RO_CLIENT_ID": C1, "DEFENDER_RO_CLIENT_SECRET": SECRET,
           "ARM_CLIENT_ID": arm_id, "ARM_CLIENT_SECRET": arm_secret}
    reasons = sd.spn_skip_reasons(env)
    assert reasons["ARM_CLIENT_ID"] == "packaging app: --discover only"
    assert "skipped ARM_CLIENT_ID: packaging app: --discover only" in sd.skip_lines(reasons)
    assert sd.spn_credentials(env) == {C1: SECRET}                  # packager=False: ARM is not an input
    attempted = []

    def factory(tenant, cid, secret, cfg, **_kw):
        attempted.append(cid)
        return _FakeApp({"access_token": "a.b.c"})
    monkeypatch.setattr("shared.auth.get_confidential_app_ephemeral", factory)
    with caplog.at_level(logging.INFO):
        await sd.run_after_unlock("ro", env)
    assert attempted == [C1]
    (info,) = [r.getMessage() for r in _info_records(caplog)]
    assert "ARM_CLIENT_ID (packaging app: --discover only)" in info
    assert arm_id not in info and arm_secret not in info


def test_unmapped_msal_prefix_is_a_visible_skip_not_a_key_error(monkeypatch):
    real_prefixes = sd.entra_spn_prefixes()
    monkeypatch.setattr(sd, "entra_spn_prefixes", lambda: (*real_prefixes, "NEWAPP"))
    env = {"NEWAPP_CLIENT_ID": "new-guid-xyz", "NEWAPP_CLIENT_SECRET": "new-secret-xyz",
           "DEFENDER_RO_CLIENT_ID": C1, "DEFENDER_RO_CLIENT_SECRET": SECRET}
    reasons = sd.spn_skip_reasons(env)                              # must not raise KeyError
    assert reasons["NEWAPP"] == "no tier mapping"
    assert "skipped NEWAPP: no tier mapping" in sd.skip_lines(reasons)
    assert "new-secret-xyz" not in "".join(sd.skip_lines(reasons)) and "new-guid-xyz" not in "".join(sd.skip_lines(reasons))
    assert sd.spn_credentials(env) == {C1: SECRET}                  # never attempted


async def test_unmapped_prefix_run_logs_one_summary_and_no_failure(monkeypatch, caplog):
    real_prefixes = sd.entra_spn_prefixes()
    monkeypatch.setattr(sd, "entra_spn_prefixes", lambda: (*real_prefixes, "NEWAPP"))
    monkeypatch.setattr("shared.auth.get_confidential_app_ephemeral",
                        lambda *a, **_kw: pytest.fail("no sign-in: an unmapped prefix must not be attempted"))
    env = {"AZURE_TENANT_IDS": T1, "NEWAPP_CLIENT_ID": "new-guid-xyz", "NEWAPP_CLIENT_SECRET": "new-secret-xyz"}
    with caplog.at_level(logging.INFO):
        await sd.run_after_unlock("ro", env)
    infos = [r.getMessage() for r in _info_records(caplog)]
    assert len(infos) == 1 and "nothing attempted (no Entra app credentials loaded)" in infos[0]
    assert "NEWAPP (no tier mapping)" in infos[0]
    assert not [r for r in caplog.records if r.levelno >= logging.WARNING]


async def test_a_code_error_warning_does_not_blame_the_tenant_list(monkeypatch, caplog):
    monkeypatch.setattr(sd, "spn_credentials", lambda env: (_ for _ in ()).throw(RuntimeError("x")))
    with caplog.at_level(logging.WARNING):
        await sd.run_after_unlock("ro", {"AZURE_TENANT_IDS": T1})
    warnings = [r.getMessage() for r in caplog.records
                if r.levelno == logging.WARNING and r.name == "shared.platform.spn_discovery"]
    assert len(warnings) == 1 and "spn discovery skipped: RuntimeError" in warnings[0]
    assert "AZURE_TENANT_IDS" not in warnings[0]


async def test_same_client_id_with_two_secrets_keeps_the_first_and_warns_by_label(monkeypatch, caplog):
    other = "other-secret-value-not-real"
    env = {"AZURE_TENANT_IDS": T1, "DEFENDER_RO_CLIENT_ID": C1, "DEFENDER_RO_CLIENT_SECRET": SECRET,
           "DEFENDER_RW_CLIENT_ID": C1.upper(), "DEFENDER_RW_CLIENT_SECRET": other}
    used = []

    def factory(tenant, cid, secret, cfg, **_kw):
        used.append(secret)
        return _FakeApp({"access_token": "a.b.c"})
    monkeypatch.setattr("shared.auth.get_confidential_app_ephemeral", factory)
    with caplog.at_level(logging.WARNING):
        await sd.run_after_unlock("rw", env)
    warnings = [r.getMessage() for r in caplog.records
                if r.levelno == logging.WARNING and r.name == "shared.platform.spn_discovery"]
    assert used == [SECRET]
    assert len(warnings) == 1 and "DEFENDER_RO" in warnings[0] and "DEFENDER_RW" in warnings[0]
    assert SECRET not in warnings[0] and other not in warnings[0] and C1 not in warnings[0]


def test_same_client_id_with_the_same_secret_is_silent(caplog):
    env = {"DEFENDER_RO_CLIENT_ID": C1, "DEFENDER_RO_CLIENT_SECRET": SECRET,
           "DEFENDER_RW_CLIENT_ID": C1, "DEFENDER_RW_CLIENT_SECRET": SECRET}
    with caplog.at_level(logging.WARNING):
        assert sd.spn_credentials(env) == {C1: SECRET}
    assert not [r for r in caplog.records if r.levelno >= logging.WARNING]


async def test_state_snapshot_is_read_off_the_event_loop_thread(monkeypatch, tmp_path):
    import threading
    on_loop = []
    real_snapshot = sd._snapshot

    def spy(path):
        on_loop.append(threading.current_thread() is threading.main_thread())
        return real_snapshot(path)
    monkeypatch.setattr(sd, "_snapshot", spy)

    async def attempt(client_id, tenant_id):
        return True, None
    await sd.discover([C1], [T1], attempt, path=tmp_path / "m.json")
    assert on_loop == [False]


# ── hook in api/secrets.py ───────────────────────────────────────────────────

def _fn(tree: ast.AST, name: str):
    return next(n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name == name)


@pytest.mark.parametrize("route,tier", [("unlock_rw", "rw"), ("unlock_rw_group", "rw"),
                                        ("unlock_ro", "ro"), ("unlock_ro_password", "ro")])
def test_every_unlock_route_schedules_discovery_with_its_tier(route, tier):
    tree = ast.parse((ROOT / "api" / "secrets.py").read_text(encoding="utf-8"))
    sched = [c for c in ast.walk(_fn(tree, route)) if isinstance(c, ast.Call)
             and getattr(c.func, "id", "") == "_schedule_spn_discovery"]
    assert len(sched) == 1 and [a.value for a in sched[0].args if isinstance(a, ast.Constant)] == [tier]


async def test_schedule_creates_a_background_task_with_the_tier(monkeypatch):
    from api import secrets as api_secrets
    ran = []

    async def fake_run(tier, env=None):
        ran.append(tier)

    monkeypatch.setattr(sd, "run_after_unlock", fake_run)
    api_secrets._schedule_spn_discovery("rw")
    for t in list(api_secrets._SPN_TASKS):
        await t
    assert ran == ["rw"]


def test_schedule_outside_an_event_loop_never_raises(caplog):
    from api import secrets as api_secrets
    with caplog.at_level(logging.WARNING):
        api_secrets._schedule_spn_discovery("ro")                  # no running loop
    assert "spn discovery not scheduled: RuntimeError" in caplog.text


def test_discovery_and_the_health_checks_never_call_or_trigger_each_other():     # T7
    api_src = (ROOT / "api" / "secrets.py").read_text(encoding="utf-8")
    idents = set()
    for n in ast.walk(_fn(ast.parse(api_src), "_schedule_spn_discovery")):
        idents.update(x for x in (getattr(n, "id", None), getattr(n, "attr", None), getattr(n, "module", None)) if x)
    assert idents and not [i for i in idents if "health" in i.lower()]
    mod = (ROOT / "shared" / "platform" / "spn_discovery.py").read_text(encoding="utf-8")
    imported = {n.module or "" for n in ast.walk(ast.parse(mod)) if isinstance(n, ast.ImportFrom)}
    assert not [m for m in imported if "health" in m or m.startswith("api")]
    callers = []
    for pattern in ("api/**/*.py", "shared/**/*.py", "server.py", "utilities/*.py", "scripts/*.py"):
        for f in ROOT.glob(pattern):
            if f.name != "spn_discovery.py" and "run_after_unlock" in f.read_text(encoding="utf-8", errors="ignore"):
                callers.append(f.relative_to(ROOT).as_posix())
    assert callers == ["api/secrets.py"]  # and there only `_schedule_spn_discovery` (checked below)
    src_lines = [ln for ln in api_src.splitlines() if "run_after_unlock" in ln]
    assert len(src_lines) == 1 and "spn_discovery.run_after_unlock(tier)" in src_lines[0]
