"""ADDON wrapper for mdo-email-hunt.py — MDO Advanced Hunting email threat hunt.

The logic lives in the script's ``run(ctx, ...)``. A missing Defender credential raises
MissingCredentialsError (via ctx.client) -- never an empty list. At least one selector
(sender/recipient/subject/url/sha256) must be provided to avoid running an unbounded hunt --
the wrapper raises AddonInputError (HTTP 422) when none is non-blank, so the operator never
sees an empty "OK". (The script's own run() still returns [] -- the legacy CLI contract.)
"""
from __future__ import annotations

import importlib.util
from pathlib import Path

from shared.addons.inputs import AddonInputError
from shared.addons.spec import AddonSpec, ParamSpec

_SCRIPT_PATH = Path(__file__).resolve().parent / "mdo-email-hunt.py"
_spec = importlib.util.spec_from_file_location("mdo_email_hunt_script", _SCRIPT_PATH)
assert _spec is not None, f"spec_from_file_location returned None for {_SCRIPT_PATH}"
_module = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_module)  # type: ignore[union-attr]


async def run(ctx, **kw):
    """Thin wrapper: the logic lives in the script's ``run`` (``run.__module__`` stays here).

    Refuses (AddonInputError -> HTTP 422) when no selector is non-blank, instead of the
    script's silent ``[]``.
    """
    if not any(str(kw.get(k) or "").strip() for k in ("sender", "recipient", "subject", "url", "sha256")):
        raise AddonInputError(
            "mdo-email-hunt: no selector given. "
            "Fix: provide at least one of sender, recipient, subject, url or sha256."
        )
    return await _module.run(ctx, **kw)


ADDON = AddonSpec(
    id="mdo-email-hunt",
    title="MDO Email Hunt",
    category="investigation",
    run=run,
    summary="Microsoft Defender for Office 365 email threat hunt.",
    creds="DEFENDER_RO",
    params=(
        ParamSpec("sender", "str", "Sender address", default=""),
        ParamSpec("recipient", "str", "Recipient address", default=""),
        ParamSpec("subject", "str", "Subject substring", default=""),
        ParamSpec("url", "str", "URL or domain", default=""),
        ParamSpec("sha256", "str", "Attachment SHA256/SHA1 hash", default=""),
        ParamSpec("hours", "int", "Look-back window (hours)", default=24),
        ParamSpec("limit", "int", "Row cap", default=1000),
    ),
)
