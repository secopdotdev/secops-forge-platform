"""ADDON wrapper for utilities/emailer.py — send a CSV report via Microsoft 365 Mail.

stage_run=False: STAGE returns a parameter preview without calling run().
Only SUBMIT sends the email (no dry-run path in the email API).

Required env vars (loaded from keyring by ensure_secrets_loaded):
  MAIL_CLIENT_ID, MAIL_CLIENT_SECRET, MAIL_SENDER_UPN, AZURE_TENANT_ID
  (falls back to DEFENDER_TENANT_ID for tenant ID, identical to the script).

Permission note: Mail.Send for ≤3 MiB attachments; Mail.Send + Mail.ReadWrite
for larger attachments (upload session path). Both as application permissions
with admin consent on MAIL_CLIENT_ID.

Offline guard: raises MissingCredentialsError when MAIL_CLIENT_ID is absent from os.environ.
"""
from __future__ import annotations

import importlib.util
import tempfile
from pathlib import Path

from shared.addons.spec import AddonSpec, ParamSpec

_SCRIPT_PATH = Path(__file__).resolve().parent / "emailer.py"
_spec = importlib.util.spec_from_file_location("emailer_script", _SCRIPT_PATH)
assert _spec is not None, f"spec_from_file_location returned None for {_SCRIPT_PATH}"
_module = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_module)  # type: ignore[union-attr]


async def run(
    ctx,
    *,
    dry_run: bool = False,  # required signature for rw tier
    to: str = "",
    subject: str = "",
    body: str = "",
    csv_content: str = "",
) -> list[dict]:
    """Send an email with optional CSV attachment.

    stage_run=False means this is never called at STAGE — only at SUBMIT.
    dry_run is accepted per rw tier contract but ignored (no dry-run in email API).
    """
    to_addresses = [addr.strip() for addr in to.replace(",", " ").split() if addr.strip()]
    sender = ctx.env.get("MAIL_SENDER_UPN", "")
    if sender and to_addresses:
        _module._guard(sender, to_addresses)  # pure: refuse a bad recipient/mailbox before any client is built
    if _module.resolve_profile(_module._mail_cfg(), None).mode != "user":  # a signed-in-user profile needs no MAIL app
        ctx.client("mail", write=True)  # raises MissingCredentialsError if creds are absent
    if not to:
        return [{"status": "error", "detail": "to is required"}]
    if not csv_content:
        return [{"status": "error", "detail": "csv_content is required"}]

    with tempfile.NamedTemporaryFile(
        mode="w", suffix=".csv", encoding="utf-8", delete=False
    ) as tmp:
        tmp.write(csv_content)
        csv_path = Path(tmp.name)

    try:
        await _module.run(
            ctx,
            sender_upn=ctx.env.get("MAIL_SENDER_UPN", ""),
            to_addresses=to_addresses,
            subject=subject,
            body_text=body,
            csv_path=csv_path,
        )
    finally:
        csv_path.unlink(missing_ok=True)

    return [{"status": "ok", "to": to, "subject": subject, "csv_rows": len(csv_content.splitlines()) - 1}]


ADDON = AddonSpec(
    id="emailer",
    title="Email a CSV Report",
    category="response",
    tier="rw",
    run=run,
    summary="Email a CSV report via Microsoft 365 (no dry-run — STAGE previews the parameters).",
    stage_run=False,
    confirm_phrase="send the email with the attached CSV (no dry-run)",
    params=(
        ParamSpec(
            "to",
            "str",
            "To",
            required=True,
            help="e.g. jdoe@contoso.com (comma-separated for multiple recipients)",
        ),
        ParamSpec(
            "subject",
            "str",
            "Subject",
        ),
        ParamSpec(
            "body",
            "str",
            "Body",
        ),
        ParamSpec(
            "csv_content",
            "str",
            "CSV Content",
            help="Paste the CSV content to attach (header line required).",
        ),
    ),
)
