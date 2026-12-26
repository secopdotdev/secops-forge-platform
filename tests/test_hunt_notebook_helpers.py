"""Notebook-facing hunt context and delegated sign-in behavior."""

import pytest

from shared.addons.context import AddonContext
from shared.hunt.context import HuntContext
from shared.hunt.notebook import interactive_login, print_availability
from shared.sentinel import LA_SCOPE


GRAPH_SCOPE = "https://graph.microsoft.com/.default"


class PublicApp:
    def __init__(self, *, cached_scopes=(), flow=None, result=None, silent_result=None):
        self.cached_scopes = set(cached_scopes)
        self.flow = flow or {"user_code": "CODE", "message": "Open the device login page"}
        self.result = result if result is not None else {"access_token": "token"}
        self.silent_result = silent_result
        self.silent_scopes = []
        self.flow_scopes = []

    def get_accounts(self):
        return [{"username": "analyst@example.com"}]

    def acquire_token_silent(self, scopes, account):
        self.silent_scopes.append(tuple(scopes))
        if self.silent_result is not None:
            return self.silent_result
        return {"access_token": "cached"} if scopes[0] in self.cached_scopes else None

    def initiate_device_flow(self, scopes):
        self.flow_scopes.append(tuple(scopes))
        return self.flow

    def acquire_token_by_device_flow(self, flow):
        return self.result


class Client:
    def __init__(self, app):
        self.app = app


def test_availability_reports_graph_hunting_and_context(capsys):
    ctx = HuntContext.from_globals(upn="analyst@example.com")
    actx = AddonContext(
        graph=object(),
        hunt_ctx=ctx,
        env={"FALCON_CLOUD": "eu-1", "HUNT_ROW_LIMIT": "75"},
        missing={"falcon": "FALCON_RO/RW pair missing", "sentinel": "workspace missing"},
    )

    print_availability(actx)

    out = capsys.readouterr().out
    assert "[ENABLED]   Defender XDR" in out
    assert "[disabled]  CrowdStrike Falcon  -- missing: FALCON_RO/RW pair missing" in out
    assert "[disabled]  Sentinel / Log Analytics  -- missing: workspace missing" in out
    assert "Microsoft auth mode : app" in out
    assert "CrowdStrike cloud   : eu-1" in out
    assert "Result row limit    : 75" in out
    assert "upn         : analyst@example.com" in out


def test_availability_does_not_treat_defender_client_as_hunting_client(capsys):
    actx = AddonContext(defender=object(), missing={"graph": "Graph credentials missing"})

    print_availability(actx)

    assert "[disabled]  Defender XDR  -- missing: Graph credentials missing" in capsys.readouterr().out


@pytest.mark.asyncio
async def test_interactive_login_checks_each_scope_on_shared_app(capsys):
    app = PublicApp(cached_scopes={GRAPH_SCOPE})
    actx = AddonContext(graph=Client(app), sentinel=Client(app), auth_mode="interactive")

    await interactive_login(actx)

    assert app.silent_scopes == [(GRAPH_SCOPE,), (LA_SCOPE,)]
    assert app.flow_scopes == [(LA_SCOPE,)]
    assert "Open the device login page" in capsys.readouterr().out


@pytest.mark.asyncio
async def test_interactive_login_ignores_defender_only_client():
    app = PublicApp()
    await interactive_login(AddonContext(defender=Client(app), auth_mode="interactive"))
    assert app.silent_scopes == []
    assert app.flow_scopes == []


@pytest.mark.asyncio
async def test_interactive_login_headless_uses_cache_without_flow(monkeypatch):
    monkeypatch.setenv("FORGE_HEADLESS", "1")
    app = PublicApp(cached_scopes={GRAPH_SCOPE, LA_SCOPE})
    await interactive_login(
        AddonContext(graph=Client(app), sentinel=Client(app), auth_mode="interactive")
    )
    assert app.silent_scopes == [(GRAPH_SCOPE,), (LA_SCOPE,)]
    assert app.flow_scopes == []


@pytest.mark.asyncio
async def test_interactive_login_headless_fails_before_uncached_flow(monkeypatch):
    monkeypatch.setenv("FORGE_HEADLESS", "1")
    app = PublicApp()
    with pytest.raises(RuntimeError, match="headless"):
        await interactive_login(AddonContext(graph=Client(app), auth_mode="interactive"))
    assert app.flow_scopes == []


@pytest.mark.asyncio
async def test_interactive_login_headless_rejects_silent_error_response(monkeypatch):
    monkeypatch.setenv("FORGE_HEADLESS", "1")
    app = PublicApp(silent_result={"error": "interaction_required"})
    with pytest.raises(RuntimeError, match="headless"):
        await interactive_login(AddonContext(graph=Client(app), auth_mode="interactive"))
    assert app.flow_scopes == []


@pytest.mark.asyncio
async def test_interactive_login_rejects_failed_device_flow():
    app = PublicApp(flow={"error_description": "cannot start"})
    with pytest.raises(RuntimeError, match="Device flow failed"):
        await interactive_login(AddonContext(graph=Client(app), auth_mode="interactive"))


@pytest.mark.asyncio
async def test_interactive_login_rejects_flow_without_message():
    app = PublicApp(flow={"user_code": "CODE"})
    with pytest.raises(RuntimeError, match="Device flow failed"):
        await interactive_login(AddonContext(graph=Client(app), auth_mode="interactive"))


@pytest.mark.asyncio
async def test_interactive_login_does_not_expose_malformed_flow_device_code(capsys):
    device_code = "synthetic-private-device-code"
    app = PublicApp(flow={"device_code": device_code})
    with pytest.raises(RuntimeError, match="Device flow failed") as error:
        await interactive_login(AddonContext(graph=Client(app), auth_mode="interactive"))

    assert device_code not in str(error.value)
    assert device_code not in capsys.readouterr().out


@pytest.mark.asyncio
async def test_interactive_login_rejects_missing_access_token():
    app = PublicApp(result={"error_description": "consent needed"})
    with pytest.raises(RuntimeError, match="consent needed"):
        await interactive_login(AddonContext(graph=Client(app), auth_mode="interactive"))


@pytest.mark.asyncio
async def test_interactive_login_is_noop_in_app_mode():
    app = PublicApp()
    await interactive_login(AddonContext(graph=Client(app)))
    assert app.silent_scopes == []
    assert app.flow_scopes == []
