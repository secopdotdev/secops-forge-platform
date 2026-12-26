"""_arm_ro_common.py — shared helpers for the RO-bundle arming CLIs.

Internal helper module (leading underscore — not a CLI entrypoint; nothing here has a
``main()`` or an ``if __name__ == "__main__":`` block). Imported by:

  - ``utilities/arm-ro-bundle.py``        (tenant-bound / Key Vault mechanism)
  - ``utilities/arm-ro-bundle-group.py``  (Entra-group / SharePoint mechanism)

Both scripts independently defined byte-for-byte identical ``_encrypt_bundle``,
``_sha256_hex``, and ``_confirm_with_timeout`` helpers, plus a near-identical MSAL
public-client token-acquisition closure (``_acquire_kv_token`` / ``_acquire_graph_token``)
that differed only in the requested scope. This module consolidates that duplication
(TD-5) into one shared implementation each script now imports.

Deliberately NOT touched: ``shared/secrets.py``'s ``unlock_ro_tenant_bound`` /
``unlock_ro_group_bound`` closures. Those are security-critical, actively used at
runtime by operators (not just the arming CLIs), and have materially different
behavior — an ``on_message`` callback for the FORGE web SSE consumer and an
``_interactive()`` guard that fails fast in unattended/scheduled contexts instead of
falling back to an interactive browser flow. Unifying them with the arming-CLI closure
below would risk behavioral drift on that path for a purely cosmetic dedup win; that
is a separate, deliberate design decision for a future change, not this one.
"""
from __future__ import annotations

import hashlib
import io
import signal
import sys
from pathlib import Path
from typing import Any

from shared.auth import AuthError, get_public_app


def encrypt_bundle(source_env: Path, password: str, output: Path) -> None:
    """Encrypt *source_env* as a single-file 7z archive to *output*."""
    try:
        import py7zr
    except ImportError:
        print("[arm] ERROR: py7zr is not installed. Run: pip install py7zr", file=sys.stderr)
        sys.exit(1)
    content = source_env.read_text(encoding="utf-8")
    buf = io.BytesIO()
    with py7zr.SevenZipFile(buf, mode="w", password=password) as arc:
        arc.set_encrypted_header(True)
        arc.writestr(content.encode("utf-8"), ".env")
    output.write_bytes(buf.getvalue())


def sha256_hex(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def confirm_with_timeout(prompt: str, timeout_seconds: int = 30) -> bool:
    """Prompt for y/N with a timeout. Defaults to N on timeout or non-'y' input.

    Uses signal.alarm on POSIX; on Windows falls back to a non-blocking thread approach.
    """
    answer: list[str] = []

    if sys.platform != "win32":
        def _handler(signum, frame):  # noqa: ANN001, ANN202
            raise TimeoutError()
        old = signal.signal(signal.SIGALRM, _handler)
        signal.alarm(timeout_seconds)
        try:
            answer.append(input(prompt))
        except (TimeoutError, EOFError):
            print("\n[arm] Timeout or EOF — defaulting to N.", file=sys.stderr)
        finally:
            signal.alarm(0)
            signal.signal(signal.SIGALRM, old)
    else:
        # Windows: use a thread with a join timeout.
        import threading
        def _read() -> None:
            try:
                answer.append(input(prompt))
            except EOFError:
                pass
        t = threading.Thread(target=_read, daemon=True)
        t.start()
        t.join(timeout=timeout_seconds)
        if t.is_alive():
            print(f"\n[arm] Timeout ({timeout_seconds}s) — defaulting to N.", file=sys.stderr)

    return bool(answer and answer[0].strip().lower() == "y")


def acquire_public_client_token(
    tenant_id: str, client_id: str, cfg: Any, scope: str, device_code: bool,
) -> dict:
    """Acquire an MSAL public-client token for *scope*: silent, then device-code or browser.

    Silent (cached account) first; then ``--device-code`` for headless arming, else the
    default interactive browser flow. This is the arming-CLI shape — always a human at a
    terminal, so an interactive-browser fallback is safe (unlike the unattended-safe
    ``unlock_ro_*_bound`` closures in ``shared/secrets.py``, which intentionally do NOT
    fall back to a browser flow — see the module docstring above).

    The silent path is only accepted if the cached result carries ``id_token_claims`` —
    a ``.default``-scope silent refresh can return an access_token with no ID token
    (confirmed MSAL Python behavior, AzureAD/microsoft-authentication-library-for-python
    #139), which would otherwise pass this function but fail the caller's
    ``verify_token_tid()`` defense-in-depth check downstream with no recovery. Falling
    through to a fresh device-code/interactive sign-in — which does return ID token
    claims — is cheap here since arming is rare and privileged; do not weaken the
    downstream tenant-binding check to route around this instead.
    """
    app = get_public_app(tenant_id, client_id, cfg)
    accounts = app.get_accounts()
    if accounts:
        result = app.acquire_token_silent([scope], account=accounts[0])
        if result and "access_token" in result and result.get("id_token_claims"):
            return result

    if device_code:
        flow = app.initiate_device_flow(scopes=[scope])
        if "error" in flow:
            raise AuthError(
                f"Device-code flow initiation failed: {flow.get('error')} — "
                f"{flow.get('error_description', '')}"
            )
        print(flow["message"], flush=True)
        return app.acquire_token_by_device_flow(flow)

    # Interactive browser flow (default).
    return app.acquire_token_interactive(scopes=[scope])
