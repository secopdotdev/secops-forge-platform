#!/usr/bin/env python3
"""emailer — Send an O365 email with a CSV file attached via Microsoft Graph.

Designed to chain with kpi-reporting/azure-sentinel-query.py:

    python kpi-reporting/azure-sentinel-query.py \\
        --query "SecurityAlert | take 100" \\
        --output-csv /tmp/alerts.csv

    python utilities/emailer.py \\
        --csv /tmp/alerts.csv \\
        --to soc@company.com analyst@company.com \\
        --subject "Daily Alert Export"

Environment variables:
    MAIL_CLIENT_ID       Required. App registration with Mail.Send AND Mail.ReadWrite
                         application permissions (both require admin consent).
    MAIL_CLIENT_SECRET   Required. Client secret for the mail app.
    MAIL_SENDER_UPN      Required. Mailbox the message is sent from (e.g. soc-alerts@company.com).
    AZURE_TENANT_ID      Required. AAD tenant ID (falls back from DEFENDER_TENANT_ID).

Attachment size routing:
    ≤ 3 MiB   — Inline FileAttachment via sendMail (single Graph call, skips Sent Items).
    3–150 MiB — Graph upload session: create draft → createUploadSession → stream chunks →
                 send draft. Note: the draft-send path always saves to Sent Items; Graph
                 offers no way to suppress this on the /messages/{id}/send endpoint.
    > 150 MiB — Rejected (hard Graph ceiling for upload sessions).

Permission note (large-file path):
    Mail.ReadWrite is required for POST /messages (draft) and createUploadSession.
    Mail.Send is required for the final .../send call.
    Both must be granted as application permissions with admin consent on MAIL_CLIENT_ID.
"""
from __future__ import annotations

import argparse
import asyncio
import base64
import contextlib
import logging
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

# Force UTF-8 console output. The default Windows console codepage (cp1252) raises
# UnicodeEncodeError when argparse prints help text containing non-ASCII (e.g. the
# "≤ 3 MiB" note below), making `emailer.py -h` crash. Guarded so importing this
# module under a test-capture stdout (which may lack reconfigure) is a no-op.
for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8")  # type: ignore[union-attr]
    except (AttributeError, ValueError, OSError):
        pass


from shared.addons.cli import execute
from shared.config import (
    MailConfig, domain_of, effective_allowed_domains, ensure_secrets_loaded, getenv_required,
    load as load_config,
)
from shared import config as _shared_config
from shared.mail_flow import (
    DELEGATED_ATTACHMENT_LIMIT, NO_MAIL_SEND_APP_PINNED, NO_MAIL_SEND_HELD, MailDeniedError, MailFlowError, MailGuardError, app_holds_mail_send, app_then_delegated_failed, check_mailbox, choose_flow,
    consent_and_app_refused, delegated_client, delegated_send_error, get_delegated_source, is_not_consented,
    mail_denial_error, resolve_profile, sendmail_path, validate_recipients,
)
from shared.secrets import ro_injected_keys
from shared.platform.credentials import require_pair
from shared.auth import get_confidential_app
from shared.http import retry_send, bearer_headers
from shared.platform.graph import GraphClient

LOG = logging.getLogger(__name__)
_RESCUED_BY_DELEGATED = "sent via the signed-in user after the application was refused"  # fixed: no ids, no addresses

# Microsoft Graph inline attachment ceiling (3 MiB).
# Above this the large-file upload session path is required.
_MAX_ATTACHMENT_BYTES = 3 * 1024 * 1024

# Hard Graph ceiling for upload sessions.
_MAX_UPLOAD_BYTES = 150 * 1024 * 1024

# Chunk size: must be a multiple of 327,680 bytes (Graph requirement for resumable uploads).
# 327,680 × 10 = 3,276,800 bytes ≈ 3.1 MiB — safely under the 4 MiB per-chunk recommendation.
_CHUNK_SIZE = 327_680 * 10


def _mail_cfg() -> MailConfig:
    """The validated [mail] table (config.toml + config.local.toml); a bad table is one MailGuardError line."""
    try:
        return _shared_config.load_mail_config_from_files()  # looked up at call time (tests isolate it)
    except (ValueError, OSError) as exc:
        text = str(exc)
        raise MailGuardError(text if text.startswith("mail config invalid: ") and "\n" not in text and len(text) <= 200
                             else "mail config invalid: config.toml or config.local.toml cannot be read. "
                                  "Fix: correct the TOML syntax") from None


def _guard(sender_upn: str, to_addresses: list[str], mail_cfg: MailConfig | None = None) -> list[str]:
    """Guard rails, in-process, BEFORE any token request; returns the normalised recipients to SEND."""
    mail_cfg = mail_cfg or _mail_cfg()
    check_mailbox(resolve_profile(mail_cfg, None), sender_upn)
    allowed = effective_allowed_domains(os.environ, ro_injected_keys())
    return validate_recipients(to_addresses, None, None, allowed, mail_cfg.max_recipients, domain_of(sender_upn))


async def _require_app_flow(graph_client, profile, delegated) -> tuple[str, bool | None]:
    """(flow, whether the claims show Mail.Send held; None unreadable, used only to word a refusal).
    Claims only choose the FIRST attempt (decision 7): an unreadable token never blocks the app send."""
    try:
        token = await graph_client._token()
    except Exception:  # noqa: BLE001 - the send repeats the call and raises the real error
        token = ""
    token = token if isinstance(token, str) else ""
    return await choose_flow(profile, token, delegated), app_holds_mail_send(token)


def _payload(subject: str, body_text: str, to_addresses: list[str], csv_path: Path, csv_bytes: bytes) -> dict:
    """The inline sendMail body (CSV base64-encoded), identical for the app and the delegated send."""
    return {"message": {"subject": subject, "body": {"contentType": "Text", "content": body_text},
                        "toRecipients": [{"emailAddress": {"address": addr}} for addr in to_addresses],
                        "attachments": [{"@odata.type": "#microsoft.graph.fileAttachment", "name": csv_path.name,
                                         "contentType": "text/csv",
                                         "contentBytes": base64.b64encode(csv_bytes).decode("ascii")}]},
            "saveToSentItems": False}


async def _send_delegated(source, profile, sender_upn: str, payload: dict, size: int) -> None:
    """Send as the signed-in user (/me, or the profile's shared mailbox). The token is requested only here, after the
    guards, the path and the size checks; the attachment limit is Graph's inline ceiling (upload session: follow-up)."""
    path = sendmail_path("delegated", sender_upn, profile.mailbox)
    if size > _MAX_ATTACHMENT_BYTES:
        raise MailFlowError(DELEGATED_ATTACHMENT_LIMIT)
    async with delegated_client(load_config(), source, bool(profile.mailbox)) as client:
        resp = await client.post(path, json=payload)
    if resp.status_code not in (200, 202):
        raise delegated_send_error(resp, source.identity, profile.mailbox)


async def _send_large(
    *,
    graph_client: GraphClient,
    sender_upn: str,
    to_addresses: list[str],
    subject: str,
    body_text: str,
    csv_path: Path,
    csv_bytes: bytes,
    mail_cfg: MailConfig | None = None,
    app_holds: bool | None = None,
) -> None:
    """Stream a large CSV attachment via the Graph upload session protocol.

    Steps:
        1. POST  /users/{upn}/messages                        — create draft
        2. POST  /users/{upn}/messages/{id}/attachments/createUploadSession
        3. PUT   {uploadUrl}  ×N chunks                       — pre-authenticated URL, no Bearer
        4. POST  /users/{upn}/messages/{id}/send              — finalise and deliver
        Cleanup: DELETE /users/{upn}/messages/{id}            — on any step 2-4 failure
    """
    to_addresses = _guard(sender_upn, to_addresses, mail_cfg)

    # 1 — Create draft (no attachment yet)
    draft_resp = await graph_client.post(
        f"/users/{sender_upn}/messages",
        json={
            "subject": subject,
            "body": {"contentType": "Text", "content": body_text},
            "toRecipients": [
                {"emailAddress": {"address": addr}} for addr in to_addresses
            ],
        },
    )
    if draft_resp.status_code != 201:
        raise mail_denial_error(draft_resp, app_holds) or RuntimeError(
            f"Draft creation failed: HTTP {draft_resp.status_code} — {draft_resp.text[:300]}"
        )
    message_id: str = draft_resp.json()["id"]
    LOG.debug("Draft created: messageId=%s", message_id)

    try:
        # 2 — Create upload session
        session_resp = await graph_client.post(
            f"/users/{sender_upn}/messages/{message_id}/attachments/createUploadSession",
            json={
                "AttachmentItem": {
                    "attachmentType": "file",
                    "name": csv_path.name,
                    "size": len(csv_bytes),
                    "contentType": "text/csv",
                }
            },
        )
        if session_resp.status_code not in (200, 201):
            raise mail_denial_error(session_resp, app_holds) or RuntimeError(
                f"Upload session creation failed: HTTP {session_resp.status_code} — {session_resp.text[:300]}"
            )
        upload_url: str = session_resp.json()["uploadUrl"]

        # 3 — Stream chunks (upload_url is pre-authenticated; do NOT add Authorization)
        # Use the underlying httpx client directly (retry_send) to avoid bearer token injection
        total = len(csv_bytes)
        offset = 0
        while offset < total:
            chunk = csv_bytes[offset : offset + _CHUNK_SIZE]
            end = offset + len(chunk) - 1
            put_resp = await retry_send(
                graph_client._client,
                "put",
                upload_url,
                headers={
                    "Content-Type": "application/octet-stream",
                    "Content-Range": f"bytes {offset}-{end}/{total}",
                },
                content=chunk,
            )
            if put_resp.status_code not in (200, 201):
                raise RuntimeError(
                    f"Chunk upload failed at bytes {offset}-{end}/{total}: "
                    f"HTTP {put_resp.status_code} — {put_resp.text[:300]}"
                )
            LOG.debug("Uploaded bytes %d-%d / %d", offset, end, total)
            offset += len(chunk)

        # 4 — Send draft
        send_resp = await graph_client.post(
            f"/users/{sender_upn}/messages/{message_id}/send",
        )
        if send_resp.status_code not in (200, 202):
            raise mail_denial_error(send_resp, app_holds) or RuntimeError(
                f"Send failed: HTTP {send_resp.status_code} — {send_resp.text[:300]}"
            )

    except Exception:
        # Clean up orphaned draft so the sender mailbox stays tidy.
        # Use underlying httpx client with retry_send to add bearer token
        try:
            token = await graph_client._token()
            await retry_send(
                graph_client._client,
                "delete",
                f"{graph_client._base}/users/{sender_upn}/messages/{message_id}",
                headers=bearer_headers(token),
            )
            LOG.debug("Cleaned up orphaned draft %s", message_id)
        except Exception as cleanup_exc:
            LOG.warning("Could not delete orphaned draft %s: %s", message_id, cleanup_exc)
        raise


async def _send(
    *,
    tenant_id: str = "",
    client_id: str = "",
    client_secret: str = "",
    sender_upn: str,
    to_addresses: list[str],
    subject: str,
    body_text: str,
    csv_path: Path,
    graph_client: GraphClient | None = None,
    mail_cfg: MailConfig | None = None,
) -> None:
    """Build and send the message via sendMail (inline) or upload session (large).

    When ``graph_client`` is None (today's call shape), this builds its own client
    from the tenant/client credentials and owns its close via `async with`. When a
    ``graph_client`` is injected, it is used without being entered/closed here — the
    caller who built it owns its close (contextlib.nullcontext).
    """
    csv_bytes = csv_path.read_bytes()
    size = len(csv_bytes)

    if size > _MAX_UPLOAD_BYTES:
        raise ValueError(
            f"CSV is {size:,} bytes ({size / 1024 / 1024:.1f} MiB) — "
            "exceeds the 150 MiB Graph upload session ceiling. "
            "Reduce row count via your KQL query before sending."
        )

    mail_cfg = mail_cfg or _mail_cfg()
    to_addresses = _guard(sender_upn, to_addresses, mail_cfg)  # before any client or token exists
    profile = resolve_profile(mail_cfg, None)
    delegated = get_delegated_source(profile.auth_username)  # local lookups only: no app, no network
    payload = _payload(subject, body_text, to_addresses, csv_path, csv_bytes) if size <= _MAX_ATTACHMENT_BYTES else {}
    if profile.mode == "user":  # never an app client or app token; no cached source = refused here, before any client
        await choose_flow(profile, "", delegated)
        return await _send_delegated(delegated, profile, sender_upn, payload, size)

    if graph_client is not None:
        client_cm = contextlib.nullcontext(graph_client)
    else:
        cfg = load_config()
        client_cm = GraphClient.from_app(cfg, get_confidential_app(tenant_id, client_id, client_secret, cfg))

    async with client_cm as graph_client:
        flow, app_holds = await _require_app_flow(graph_client, profile, delegated)
        unconsented: MailFlowError | None = None
        if flow == "delegated":
            try:
                return await _send_delegated(delegated, profile, sender_upn, payload, size)
            except MailFlowError as exc:
                if not is_not_consented(exc):
                    raise
                unconsented = exc  # decision 7: claims never pre-block; the app is attempted once
        try:
            await _send_app(graph_client, sender_upn, to_addresses, subject, body_text, csv_path, csv_bytes, mail_cfg,
                            app_holds, payload)
        except MailFlowError as app_exc:
            if unconsented is not None:
                raise consent_and_app_refused(unconsented) from None
            if profile.mode == "app" and isinstance(app_exc, MailDeniedError) and str(app_exc) != NO_MAIL_SEND_HELD:
                raise MailDeniedError(NO_MAIL_SEND_APP_PINNED) from None  # the user token was not used: say that, not "none exists"
            if not (isinstance(app_exc, MailDeniedError) and flow == "app" and delegated is not None
                    and profile.mode != "app"):
                raise
        else:
            return
        # Decision 7: the call result decides. The app send was refused (observed) and a cached FORGE user exists: one
        # silent delegated attempt (same guards, no prompt), then ONE line that states both observed outcomes.
        try:
            await _send_delegated(delegated, profile, sender_upn, payload, size)
        except Exception as deleg_exc:  # noqa: BLE001 - every delegated failure is reported as the one combined line
            raise app_then_delegated_failed(deleg_exc) from None
        LOG.info(_RESCUED_BY_DELEGATED)
        return


async def _send_app(graph_client, sender_upn, to_addresses, subject, body_text, csv_path, csv_bytes, mail_cfg,
                    app_holds, payload) -> None:
    """The app-permission send: inline sendMail up to 3 MiB, the upload session above it."""
    if len(csv_bytes) <= _MAX_ATTACHMENT_BYTES:
        resp = await graph_client.post(sendmail_path("app", sender_upn), json=payload)
        if resp.status_code not in (200, 202):
            raise mail_denial_error(resp, app_holds) or RuntimeError(
                f"sendMail failed: HTTP {resp.status_code} — {resp.text[:300]}"
            )
    else:
        await _send_large(
            graph_client=graph_client, sender_upn=sender_upn, to_addresses=to_addresses, subject=subject,
            body_text=body_text, csv_path=csv_path, csv_bytes=csv_bytes, mail_cfg=mail_cfg, app_holds=app_holds,
        )


def _parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="Send an O365 email with a CSV attachment via Microsoft Graph.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    p.add_argument(
        "--csv",
        required=True,
        type=Path,
        metavar="PATH",
        help="Path to the CSV file to attach.",
    )
    p.add_argument(
        "--to",
        required=True,
        nargs="+",
        metavar="ADDRESS",
        help="Recipient email address(es). Space- or comma-separated.",
    )
    p.add_argument(
        "--subject",
        default=None,
        help="Email subject. Defaults to 'Query Results — {ISO timestamp}'.",
    )
    p.add_argument(
        "--body",
        default="Please find the query results attached.",
        help="Plain-text email body.",
    )
    p.add_argument(
        "--sender",
        default=None,
        help="Override MAIL_SENDER_UPN env var for this send.",
    )
    return p.parse_args()


def _resolve_recipients(raw: list[str]) -> list[str]:
    """Accept both space-separated and comma-separated address lists."""
    addresses: list[str] = []
    for entry in raw:
        for addr in entry.split(","):
            addr = addr.strip()
            if addr:
                addresses.append(addr)
    return addresses


async def run(
    ctx,
    *,
    sender_upn: str,
    to_addresses: list[str],
    subject: str,
    body_text: str,
    csv_path: Path,
) -> list[dict]:
    """Send an email with a CSV attachment, using the context's injected mail client."""
    mail_cfg = _mail_cfg()
    to_addresses = _guard(sender_upn, to_addresses, mail_cfg)  # pure: refuse BEFORE any client or MSAL app is built
    user_only = resolve_profile(mail_cfg, None).mode == "user"  # signed-in-user profile: no app client is ever built
    await _send(
        mail_cfg=mail_cfg,
        graph_client=None if user_only else ctx.client("mail", write=True),
        sender_upn=sender_upn,
        to_addresses=to_addresses,
        subject=subject,
        body_text=body_text,
        csv_path=csv_path,
    )
    return [{"status": "ok", "to": ", ".join(to_addresses), "subject": subject}]


async def main() -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s  %(levelname)-7s  %(message)s")
    args = _parse_args()
    await ensure_secrets_loaded()

    csv_path = args.csv
    if not csv_path.exists():
        LOG.error("CSV file not found: %s", csv_path)
        return 1

    to_addresses = _resolve_recipients(args.to)
    if not to_addresses:
        LOG.error("No valid recipient addresses supplied.")
        return 1

    subject = args.subject or f"Query Results — {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}"

    # Validated for their error-message side effect only — ctx.client("mail", write=True)
    # and ctx.env actually supply credentials to run() now.
    tenant_id     = getenv_required("AZURE_TENANT_ID", "DEFENDER_TENANT_ID")
    client_id, client_secret = require_pair("MAIL")
    sender_upn    = args.sender or getenv_required("MAIL_SENDER_UPN")

    LOG.info("Sending '%s' to %s (attachment: %s, %s bytes)",
             subject, ", ".join(to_addresses), csv_path.name,
             f"{csv_path.stat().st_size:,}")

    try:
        await execute(
            run, tier="ro", unlock=None, platforms=(), cfg=load_config(),
            params={"sender_upn": sender_upn, "to_addresses": to_addresses, "subject": subject,
                    "body_text": args.body, "csv_path": csv_path},
            finish=lambda _r: 0,
        )
    except (ValueError, MailFlowError) as exc:
        LOG.error("%s", exc)
        return 1
    except Exception as exc:
        LOG.error("Send failed: %s", exc)
        return 1

    LOG.info("Email sent.")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(asyncio.run(main()))
    except KeyboardInterrupt:
        print("\nStopped.")
        raise SystemExit(0)
