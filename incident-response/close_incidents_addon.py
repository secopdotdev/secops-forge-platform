"""ADDON wrapper for incident-response/close-incidents.py — imported via
spec_from_file_location because the production script's filename is hyphenated.
The CLI script itself is unchanged; this module only adapts its extracted
stage_incidents / submit_incidents cores to the AddonContext/AddonSpec shape.

Note: api/actions.py also imports close-incidents.py DIRECTLY (not through this
addon) at the _load_close_incidents_module() function to power the tenant-picker
endpoint. That import path is unaffected by this addon registration.

run() handles the stage (dry_run=True) and submit (dry_run=False) paths:
- dry_run=True (STAGE): validates the filter tree, resolves tenant IDs, calls
  stage_incidents() with RO credentials from ctx.creds("DEFENDER", write=False).
  Returns rows with target_id = f"{tenant_id}:{incident_id}".
- dry_run=False (SUBMIT): parses the frozen incident set from input_text, calls
  submit_incidents() with RW credentials from ctx.creds("DEFENDER", write=True).
  PATCHes exactly the frozen set — never re-queries from the filter tree.
"""
from __future__ import annotations

import importlib.util
from pathlib import Path

from shared.addons.context import MissingCredentialsError
from shared.addons.inputs import AddonInputError, parse_targets
from shared.addons.spec import AddonSpec, InputSpec, ParamSpec

_SCRIPT_PATH = Path(__file__).resolve().parent / "close-incidents.py"
_spec = importlib.util.spec_from_file_location("close_incidents_script", _SCRIPT_PATH)
assert _spec is not None, f"spec_from_file_location returned None for {_SCRIPT_PATH}"
_module = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_module)  # type: ignore[union-attr]

_INPUT = InputSpec(
    kind="frozen_csv",
    label="Frozen incident set (from STAGE)",
    help="Filled automatically from the STAGE result; SUBMIT closes exactly these rows",
    id_columns=("tenant_id", "incident_id"),
    optional_at_stage=True,
)


def _payload(classification: str, determination: str, resolving_comment: str) -> dict:
    valid = _module._CLASSIFICATION_DETERMINATIONS.get(classification, ())
    if determination not in valid:
        raise AddonInputError(
            f"determination {determination!r} is not valid for classification "
            f"{classification!r}; valid: {', '.join(valid)}"
        )
    return _module._close_payload(classification, determination, resolving_comment)


async def run(
    ctx,
    *,
    dry_run: bool = False,
    input_text: str | None = None,
    tenant_ids: str = "",
    filter: str = "",  # noqa: A002
    classification: str = "",
    determination: str = "",
    resolving_comment: str = "",
):
    """Bulk-close Defender XDR incidents per tenant.

    Thin delegator to the script's own run() (shared core):
    adapts the addon's frozen-CSV input into a (tenant_id, incident_id) target
    list and passes through. ``_payload()`` runs first purely for its
    classification/determination compatibility check (AddonInputError) --
    its returned payload is discarded; the script's own run() builds the real
    payload itself (duplicated, matching the filter-tree validation's own
    duplication for the same reason: this check must still fire for the addon
    dispatch path, which never goes through main()'s argparse choices).

    STAGE (dry_run=True): validates the filter tree, resolves tenant IDs from
    tenant_ids / AZURE_TENANT_IDS / DEFENDER_TENANT_ID, discovers matching
    non-closed incidents using resolve_app_credentials(["DEFENDER_RO",
    "DEFENDER_RW"]) -- the script's own STAGE credential mechanism, NOT
    ctx.creds (see close-incidents.py's run() docstring) -- and returns a
    preview row per match with status='dry-run'.  Zero PATCH calls are made.

    SUBMIT (dry_run=False): reads the frozen incident set from input_text
    (tenant_id,incident_id CSV produced by STAGE), PATCHes exactly those
    incidents using RW credentials (ctx.ensure_rw() + ctx.creds(write=True),
    inside the script's run()).  The filter tree is NOT re-evaluated; SUBMIT
    operates only on the frozen set.
    """
    _payload(classification, determination, resolving_comment)  # raises AddonInputError on a bad pairing
    targets = None
    if not dry_run:
        targets = [(t.row["tenant_id"], t.row["incident_id"])
                   for t in parse_targets(_INPUT, input_text)]
    if dry_run:
        # STAGE resolves creds via the script's resolve_app_credentials(), which
        # sys.exit()s when no pair is set. Convert to the catchable
        # MissingCredentialsError so the FORGE dispatch maps it to HTTP 503.
        try:
            return await _module.run(
                ctx,
                dry_run=dry_run,
                targets=targets,
                tenant_ids=tenant_ids,
                filter=filter,
                classification=classification,
                determination=determination,
                resolving_comment=resolving_comment,
            )
        except SystemExit as exc:
            raise MissingCredentialsError(f"close-incidents: {exc}") from exc
    return await _module.run(
        ctx,
        dry_run=dry_run,
        targets=targets,
        tenant_ids=tenant_ids,
        filter=filter,
        classification=classification,
        determination=determination,
        resolving_comment=resolving_comment,
    )


ADDON = AddonSpec(
    id="close-incidents",
    title="Close Defender Incidents",
    category="response",
    tier="rw",
    run=run,
    input=_INPUT,
    emits_per_target_progress=True,
    summary=(
        "Bulk-close Microsoft Defender XDR incidents per tenant, driven by an "
        "operator-built filter (age / title / severity+status / alert-count / "
        "product / analytic-rule).  STAGE discovers matching non-closed incidents "
        "and produces a frozen set; SUBMIT closes exactly those incidents."
    ),
    creds="DEFENDER_RO_CLIENT_ID + DEFENDER_RO_CLIENT_SECRET (STAGE); DEFENDER_RW_CLIENT_ID + DEFENDER_RW_CLIENT_SECRET (SUBMIT, RW unlock required)",
    confirm_phrase=(
        "close the exact Defender incidents listed above — this also "
        "resolves every active alert beneath them"
    ),
    params=(
        ParamSpec(
            "tenant_ids", "str", "Tenants",
            help="Comma-separated tenant GUIDs selected in the tenant picker (STAGE only).",
        ),
        ParamSpec(
            "filter", "filtertree", "Incident filter",
            required=True,
        ),
        ParamSpec(
            "classification", "enum", "Classification",
            required=True,
            choices=("truePositive", "falsePositive", "informationalExpectedActivity"),
        ),
        ParamSpec(
            "determination", "enum", "Determination",
            required=True,
            choices=(
                "multiStagedAttack", "maliciousUserActivity", "compromisedAccount",
                "malware", "phishing", "unwantedSoftware", "securityTesting",
                "lineOfBusinessApplication", "confirmedActivity", "notMalicious",
                "notEnoughDataToValidate", "other",
            ),
        ),
        ParamSpec(
            "resolving_comment", "str", "Resolution note",
            help="Optional operator-supplied note recorded on the incident.",
        ),
    ),
)
