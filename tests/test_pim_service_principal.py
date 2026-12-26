"""PIM-02: true-headless service-principal (client-credentials) auth path.

Hermetic tests for the new --service-principal flow in
utilities/azure-pim-requestor.py -- no network, no real MSAL app construction,
no real ConfidentialClientApplication.

Scope note (see final report): these tests verify the MECHANISM is wired
correctly (credential resolution, provider protocol conformance, CLI flag
plumbing, error handling for the concrete-tenant requirement). They do NOT --
and cannot, hermetically -- verify that Microsoft Entra PIM's selfActivate
endpoint actually accepts an app-only token for a service principal's own
Entra directory-role eligibility. That is a live-tenant/grounding question
flagged in the PIM-02 delivery report, not something a mock can confirm.
"""
from __future__ import annotations

import argparse
import importlib.util
import pathlib
import sys as _sys
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

# Load the hyphenated script via importlib (same pattern as test_pim_scope_diagnostic.py).
_SCRIPT = pathlib.Path(__file__).parent.parent / "utilities" / "azure-pim-requestor.py"
_spec = importlib.util.spec_from_file_location("azure_pim_requestor_sp", _SCRIPT)
assert _spec is not None and _spec.loader is not None
_mod = importlib.util.module_from_spec(_spec)
_sys.modules.setdefault("azure_pim_requestor_sp", _mod)
_spec.loader.exec_module(_mod)

_MsalConfidentialTokenProvider = _mod._MsalConfidentialTokenProvider
_resolve_service_principal_credentials = _mod._resolve_service_principal_credentials
_build_credential = _mod._build_credential
_AsyncTokenProvider = _mod._AsyncTokenProvider


# ---------------------------------------------------------------------------
# _MsalConfidentialTokenProvider -- protocol conformance + delegation
# ---------------------------------------------------------------------------

async def test_confidential_token_provider_delegates_to_acquire_token_async():
    """get_token(scope) calls shared.auth.acquire_token_async(app, [scope])
    -- the same helper already used by Defender's confidential-client auth."""
    fake_app = MagicMock()
    provider = _MsalConfidentialTokenProvider(fake_app)

    with patch.object(_mod, "acquire_token_async",
                       AsyncMock(return_value="fake-access-token")) as mock_acquire:
        token = await provider.get_token("https://management.azure.com/.default")

    assert token == "fake-access-token"
    mock_acquire.assert_awaited_once_with(fake_app, ["https://management.azure.com/.default"])


def test_confidential_token_provider_satisfies_async_token_provider_protocol():
    """Structural check: has an async get_token(scope) -> str method, matching
    _AsyncTokenProvider so it's a drop-in for _build_credential's return type."""
    provider = _MsalConfidentialTokenProvider(MagicMock())
    assert hasattr(provider, "get_token")
    assert callable(provider.get_token)


# ---------------------------------------------------------------------------
# _resolve_service_principal_credentials -- env resolution, never the RW bundle
# ---------------------------------------------------------------------------

def test_resolve_sp_credentials_reads_azure_pim_rw_env_vars(monkeypatch):
    monkeypatch.setenv("AZURE_PIM_RW_CLIENT_ID", "sp-client-id")
    monkeypatch.setenv("AZURE_PIM_RW_CLIENT_SECRET", "sp-client-secret")
    client_id, client_secret = _resolve_service_principal_credentials()
    assert client_id == "sp-client-id"
    assert client_secret == "sp-client-secret"


def test_resolve_sp_credentials_exits_when_client_id_missing(monkeypatch):
    monkeypatch.delenv("AZURE_PIM_RW_CLIENT_ID", raising=False)
    monkeypatch.setenv("AZURE_PIM_RW_CLIENT_SECRET", "sp-client-secret")
    with pytest.raises(SystemExit):
        _resolve_service_principal_credentials()


def test_resolve_sp_credentials_exits_when_secret_missing(monkeypatch):
    monkeypatch.setenv("AZURE_PIM_RW_CLIENT_ID", "sp-client-id")
    monkeypatch.delenv("AZURE_PIM_RW_CLIENT_SECRET", raising=False)
    with pytest.raises(SystemExit):
        _resolve_service_principal_credentials()


def test_resolve_sp_credentials_exit_message_mentions_non_interactive_delivery(monkeypatch):
    """The actionable exit message must steer operators away from secrets-rw.7z
    (which requires an interactive unlock_rw() prompt -- exactly what this
    headless flag exists to avoid) and toward OS-env delivery."""
    monkeypatch.delenv("AZURE_PIM_RW_CLIENT_ID", raising=False)
    monkeypatch.delenv("AZURE_PIM_RW_CLIENT_SECRET", raising=False)
    with pytest.raises(SystemExit) as exc_info:
        _resolve_service_principal_credentials()
    message = str(exc_info.value.code)
    assert "AZURE_PIM_RW_CLIENT_ID" in message
    assert "AZURE_PIM_RW_CLIENT_SECRET" in message
    assert "unlock_rw" in message or "secrets-rw.7z" in message


# ---------------------------------------------------------------------------
# _build_credential -- service-principal branch
# ---------------------------------------------------------------------------

def _sp_args(tenant_id: str | None = "11111111-1111-1111-1111-111111111111") -> argparse.Namespace:
    return argparse.Namespace(
        service_principal=True, device_code=False, tenant_id=tenant_id, client_id=None,
    )


def test_build_credential_service_principal_requires_concrete_tenant():
    """No tenant resolved (None) -> RuntimeError, never silently falls back to
    a 'common'/multi-tenant authority (client-credentials has no such concept)."""
    with pytest.raises(RuntimeError, match="concrete tenant"):
        _build_credential(_sp_args(tenant_id=None), cfg=MagicMock(), scope="https://x/.default")


def test_build_credential_service_principal_builds_confidential_app(monkeypatch):
    monkeypatch.setenv("AZURE_PIM_RW_CLIENT_ID", "sp-id")
    monkeypatch.setenv("AZURE_PIM_RW_CLIENT_SECRET", "sp-secret")
    fake_app = MagicMock()
    cfg = MagicMock()

    # Ephemeral (in-memory-only) cache variant, NOT get_confidential_app -- the
    # service-principal path deliberately avoids the shared persisted cache
    # (plaintext on Linux, no DPAPI equivalent). See shared/auth.py's
    # get_confidential_app_ephemeral() docstring.
    with patch.object(_mod, "get_confidential_app_ephemeral", return_value=fake_app) as mock_get_app:
        provider = _build_credential(_sp_args(), cfg=cfg, scope="https://management.azure.com/.default")

    mock_get_app.assert_called_once_with(
        "11111111-1111-1111-1111-111111111111", "sp-id", "sp-secret", cfg,
    )
    assert isinstance(provider, _MsalConfidentialTokenProvider)
    assert provider._app is fake_app


def test_build_credential_service_principal_never_calls_public_client_flows(monkeypatch):
    """--service-principal must never trigger a browser or device-code prompt --
    that would defeat the entire point of a true-headless auth path."""
    monkeypatch.setenv("AZURE_PIM_RW_CLIENT_ID", "sp-id")
    monkeypatch.setenv("AZURE_PIM_RW_CLIENT_SECRET", "sp-secret")

    with patch.object(_mod, "get_confidential_app_ephemeral", return_value=MagicMock()), \
         patch.object(_mod, "get_public_app") as mock_public_app, \
         patch.object(_mod, "_run_msal_interactive_flow") as mock_interactive, \
         patch.object(_mod, "_run_msal_device_code_flow") as mock_device_code:
        _build_credential(_sp_args(), cfg=MagicMock(), scope="https://management.azure.com/.default")

    mock_public_app.assert_not_called()
    mock_interactive.assert_not_called()
    mock_device_code.assert_not_called()


# ---------------------------------------------------------------------------
# CLI wiring -- --service-principal flag
# ---------------------------------------------------------------------------

def _build_parser() -> argparse.ArgumentParser:
    """Rebuild just the auth-flow mutually-exclusive group as main() does,
    without invoking the full main() (which needs a running event loop and
    does network-adjacent setup)."""
    parser = argparse.ArgumentParser()
    auth_grp = parser.add_mutually_exclusive_group()
    auth_grp.add_argument("--device-code", action="store_true")
    auth_grp.add_argument("--service-principal", action="store_true")
    return parser


def test_service_principal_and_device_code_are_mutually_exclusive():
    parser = _build_parser()
    with pytest.raises(SystemExit):
        parser.parse_args(["--device-code", "--service-principal"])


def test_service_principal_flag_parses_true():
    parser = _build_parser()
    args = parser.parse_args(["--service-principal"])
    assert args.service_principal is True
    assert args.device_code is False


def test_main_argparser_registers_service_principal_flag():
    """The real main() parser (not the reconstructed one above) has the flag,
    proving it's actually wired into the shipped CLI, not just a scratch test."""
    import inspect
    source = inspect.getsource(_mod.main)
    assert "--service-principal" in source
    assert "AZURE_PIM_RW_CLIENT_ID" in source


# ---------------------------------------------------------------------------
# rw-template.env placement -- AZURE_PIM_RW_* must NOT be a fillable key there
# ---------------------------------------------------------------------------

def test_azure_pim_rw_creds_are_not_fillable_in_env_rw_template():
    """AZURE_PIM_RW_CLIENT_ID/SECRET must never appear as a `KEY=` line in
    rw-template.env.

    That template is fill-then-encrypt into secrets-rw.7z, unlocked only via
    unlock_rw() -- which explicitly REFUSES non-interactive contexts (getpass).
    Filling this credential there would encrypt it behind a prompt that can
    never fire in the cron/systemd context --service-principal exists for,
    silently breaking the exact use case this credential is for. Regression
    guard for that placement mistake (caught in review, not by
    tests/test_secrets_templates.py's is_interactive_rw() naming-only check --
    AZURE_PIM_RW_CLIENT_ID matches the `_RW_` naming pattern and would NOT be
    flagged as an offender there even though it's semantically wrong).
    The real delivery path is documented in
    scripts/systemd/secops-pim.env.example instead.
    """
    repo_root = pathlib.Path(__file__).parent.parent
    rw_template_text = (repo_root / "rw-template.env").read_text(encoding="utf-8")
    entries = {}
    for line in rw_template_text.splitlines():
        code_part = line.split("#", 1)[0].strip()
        if not code_part or "=" not in code_part:
            continue
        key, _, _ = code_part.partition("=")
        entries[key.strip()] = True
    assert "AZURE_PIM_RW_CLIENT_ID" not in entries
    assert "AZURE_PIM_RW_CLIENT_SECRET" not in entries
    # The credential is still documented (discoverability), just not fillable here.
    assert "AZURE_PIM_RW_CLIENT_ID" in rw_template_text


def test_azure_pim_rw_creds_are_fillable_in_systemd_env_example():
    """The actual fill-in location for AZURE_PIM_RW_* is the OS-env template,
    not the DPAPI-bundle template."""
    repo_root = pathlib.Path(__file__).parent.parent
    example_path = repo_root / "scripts" / "systemd" / "secops-pim.env.example"
    assert example_path.exists()
    text = example_path.read_text(encoding="utf-8")
    assert "AZURE_PIM_RW_CLIENT_ID=" in text
    assert "AZURE_PIM_RW_CLIENT_SECRET=" in text


# ---------------------------------------------------------------------------
# load_me() -- confidential-client path must skip GET /me (adversarial-review fix)
#
# GET /me is DELEGATED-only; an app-only (client-credentials) token has no
# signed-in user and Graph rejects it (commonly HTTP 400, not the 403 the
# guest-tenant fallback handles). Before this fix, EVERY --service-principal
# run failed at this exact call, before any role activation was attempted.
# ---------------------------------------------------------------------------

def _b64url_json(payload: dict) -> str:
    import base64 as _b64
    import json as _json
    raw = _json.dumps(payload).encode("utf-8")
    return _b64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _fake_jwt(**claims) -> str:
    header = _b64url_json({"alg": "none", "typ": "JWT"})
    payload = _b64url_json(claims)
    return f"{header}.{payload}.fake-signature"


async def test_load_me_confidential_client_skips_graph_me_call():
    """PIMActivator.load_me() must NOT call GET /me for a confidential-client
    provider -- it must derive identity from the token's own oid claim, with
    zero network calls to _send_with_retry."""
    provider = _MsalConfidentialTokenProvider(MagicMock())
    provider.get_token = AsyncMock(return_value=_fake_jwt(oid="sp-object-id-123"))

    client = MagicMock()
    pim = _mod.PIMActivator(provider, "test", client)
    pim._send_with_retry = AsyncMock(side_effect=AssertionError(
        "GET /me must not be called for a confidential-client (app-only) token provider"
    ))

    await pim.load_me()

    assert pim.me == {"id": "sp-object-id-123", "userPrincipalName": ""}
    pim._send_with_retry.assert_not_called()


async def test_load_me_confidential_client_raises_when_token_has_no_identity_claim():
    """A confidential-client token with no oid/appid/azp claim cannot be used
    to derive an identity -- must raise AuthError, not silently proceed with
    an empty/garbage principal id."""
    provider = _MsalConfidentialTokenProvider(MagicMock())
    provider.get_token = AsyncMock(return_value=_fake_jwt(sub="not-an-identity-claim"))

    client = MagicMock()
    pim = _mod.PIMActivator(provider, "test", client)

    with pytest.raises(_mod.AuthError):
        await pim.load_me()


async def test_load_me_delegated_client_still_calls_graph_me():
    """A NON-confidential (delegated, public-client) provider must still take
    the original GET /me path -- this fix must not change behavior for the
    existing interactive/device-code flows."""
    provider = MagicMock()  # not a _MsalConfidentialTokenProvider instance
    provider.get_token = AsyncMock(return_value=_fake_jwt(oid="should-not-be-used"))

    client = MagicMock()
    pim = _mod.PIMActivator(provider, "test", client)
    fake_resp = MagicMock(status_code=200)
    fake_resp.json.return_value = {"id": "delegated-user-id", "userPrincipalName": "user@example.com"}
    pim._send_with_retry = AsyncMock(return_value=fake_resp)

    await pim.load_me()

    pim._send_with_retry.assert_called_once()
    assert pim.me == {"id": "delegated-user-id", "userPrincipalName": "user@example.com"}
