"""ADDON wrapper for utilities/ioc-pusher.py — push IOC indicators to CrowdStrike and Defender.

Pushes through write-scope clients built on demand via ctx.client(name,
write=True) -- strict RW-only, never an RO fallback (ONE path for a write
action). ctx.falcon/ctx.defender (the tier-aware,
RW-preferring-with-RO-fallback prebuilt fields) are never used for the actual
push -- using them here would risk silently pushing with read-only
credentials if RW creds are absent but RO creds are present.

IOC input format for the `iocs` parameter: comma-separated "type:value" pairs,
e.g. "sha256:abc123...,ip:1.2.3.4".  Valid types: hash, ip, domain, url.

Dry-run (STAGE): returns preview rows with status="dry-run" without touching
any live CrowdStrike or Defender API. STAGE must not require an RW unlock --
platform availability for dry_run is decided from the plain, RO-fallback-aware
ctx.falcon/ctx.defender fields (populated as soon as RO or RW credentials
exist), matching pre-migration behavior. _push_to_crowdstrike_sync and
_push_to_defender never touch the client object in their dry_run branch (each
returns/continues before using it), so passing either field straight through
is safe even if it happens to be an RO-scoped client.

Live push (SUBMIT, dry_run=False): platform availability and the client
actually used are both the strict, fail-closed ctx.client(name, write=True)
(never ctx.falcon/ctx.defender) -- avoids silently pushing with read-only
credentials.

Offline guard: raises MissingCredentialsError when NEITHER platform is
available for the current mode. When exactly one platform is unavailable,
that platform is warn-skipped and the other is still pushed to (unchanged
behavior). A push failure on a reachable platform degrades to per-IOC error
rows rather than raising (tolerant, same as the pre-existing Defender
behavior; now applied symmetrically to CrowdStrike too since its former
internal write-client-construction try/except moved out to this call site).
"""
from __future__ import annotations

import importlib.util
from datetime import datetime, timezone
from pathlib import Path

from shared.addons.context import MissingCredentialsError
from shared.addons.inputs import AddonInputError
from shared.addons.spec import AddonSpec, ParamSpec

_SCRIPT_PATH = Path(__file__).resolve().parent / "ioc-pusher.py"
_spec = importlib.util.spec_from_file_location("ioc_pusher_script", _SCRIPT_PATH)
assert _spec is not None, f"spec_from_file_location returned None for {_SCRIPT_PATH}"
_module = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_module)  # type: ignore[union-attr]


def _parse_ioc_pairs(iocs: str, action: str, expiration_days: int) -> list[dict]:
    """Parse comma-separated 'type:value' pairs into ioc dicts."""
    result: list[dict] = []
    for token in iocs.split(","):
        token = token.strip()
        if not token:
            continue
        parts = token.split(":", 1)
        if len(parts) != 2:
            continue
        ioc_type, ioc_value = parts[0].strip().lower(), parts[1].strip()
        if not ioc_value or ioc_type not in _module._VALID_TYPES:
            continue
        result.append({
            "type": ioc_type,
            "value": ioc_value,
            "action": action,
            "expiration_days": expiration_days,
        })
    return result


async def run(
    ctx,
    *,
    dry_run: bool = False,
    iocs: str = "",
    platforms: str = "crowdstrike,defender",
    action: str = "detect",
    expiration_days: int = 30,
    title: str = "",
):
    """Push IOC indicators to CrowdStrike and/or Defender.

    Returns a list of result dicts (ioc_value, platform, action, status, detail,
    timestamp_utc) — same shape as the CLI's CSV output.

    Raises MissingCredentialsError when NEITHER platform is available for the
    current mode (dry_run=True: neither ctx.falcon nor ctx.defender is set;
    dry_run=False: ctx.client(name, write=True) raises for both falcon and
    defender). Raises AddonInputError when no parseable IOC type:value pairs
    are found in the iocs string.
    """
    def _try_client(name: str):
        try:
            return ctx.client(name, write=True), None
        except MissingCredentialsError as exc:
            return None, exc

    if dry_run:
        # STAGE must not require an RW unlock -- availability uses the plain,
        # RO-fallback-aware ctx.falcon/ctx.defender fields (populated as soon as
        # RO or RW credentials exist), matching pre-migration behavior. Neither
        # _push_to_crowdstrike_sync nor _push_to_defender touches the client
        # object in their dry_run branch, so passing either field straight
        # through below is safe even if it is an RO-scoped client.
        falcon = ctx.falcon
        falcon_err = None if falcon is not None else MissingCredentialsError(
            "ioc-pusher: no CrowdStrike credentials — FALCON_RO_CLIENT_ID / FALCON_RW_CLIENT_ID not set"
        )
        defender = ctx.defender
        defender_err = None if defender is not None else MissingCredentialsError(
            "ioc-pusher: no Defender credentials — DEFENDER_RO_CLIENT_ID / DEFENDER_RW_CLIENT_ID not set"
        )
    else:
        # Live push (SUBMIT): strict, fail-closed RW-only client -- never the
        # RW-preferring-with-RO-fallback ctx.falcon/ctx.defender fields, to avoid
        # silently pushing with read-only credentials.
        falcon, falcon_err = _try_client("falcon")
        defender, defender_err = _try_client("defender")

    if falcon is None and defender is None:
        if dry_run:
            raise MissingCredentialsError(
                "ioc-pusher: no CrowdStrike or Defender credentials — "
                "FALCON_RO_CLIENT_ID / FALCON_RW_CLIENT_ID / "
                "DEFENDER_RO_CLIENT_ID / DEFENDER_RW_CLIENT_ID not set"
            )
        raise MissingCredentialsError(
            "ioc-pusher: no CrowdStrike or Defender write credentials — "
            "FALCON_RW_CLIENT_ID / DEFENDER_RW_CLIENT_ID not set"
        )

    ioc_list = _parse_ioc_pairs(iocs, action, expiration_days)
    if not ioc_list:
        raise AddonInputError("ioc-pusher: no parseable IOC type:value pairs in the iocs parameter")

    active_platforms = {p.strip().lower() for p in platforms.split(",")}
    all_rows: list[dict] = []

    # ── CrowdStrike ───────────────────────────────────────────────────────────
    if "crowdstrike" in active_platforms:
        if falcon is None:
            ctx.log.warning("ioc-pusher: no Falcon write client — skipping CrowdStrike push (%s)", falcon_err)
        else:
            # _push_to_crowdstrike_sync takes an already-built write-scope Falcon
            # client (ctx.client("falcon", write=True)) -- it no longer builds its
            # own client internally. The build-failure try/except that used to live
            # inside _push_to_crowdstrike_sync moves out to here, so a
            # push failure still degrades to per-IOC error rows instead of raising
            # (same tolerance as the Defender branch below).
            try:
                cs_rows = await _module._push_to_crowdstrike_sync(falcon, ioc_list, dry_run)
            except Exception as exc:
                ctx.log.error("ioc-pusher: CrowdStrike push failed: %s", exc)
                ts = datetime.now(timezone.utc).isoformat()
                cs_rows = [
                    {
                        "ioc_value": i["value"],
                        "platform": "crowdstrike",
                        "action": i["action"],
                        "status": "error",
                        "detail": str(exc)[:200],
                        "timestamp_utc": ts,
                    }
                    for i in ioc_list
                ]
            all_rows.extend(cs_rows)

    # ── Defender ──────────────────────────────────────────────────────────────
    if "defender" in active_platforms:
        if defender is None:
            ctx.log.warning("ioc-pusher: no Defender write client — skipping Defender push (%s)", defender_err)
        else:
            # _push_to_defender takes an already-built write-scope DefenderClient
            # (ctx.client("defender", write=True)) whose .post() acquires its own
            # token internally, so no separate acquire_token_async/make_client
            # dance is needed here.
            try:
                def_rows = await _module._push_to_defender(defender, ioc_list, dry_run)
            except Exception as exc:
                ctx.log.error("ioc-pusher: Defender push failed: %s", exc)
                ts = datetime.now(timezone.utc).isoformat()
                def_rows = [
                    {
                        "ioc_value": i["value"],
                        "platform": "defender",
                        "action": i["action"],
                        "status": "error",
                        "detail": str(exc)[:200],
                        "timestamp_utc": ts,
                    }
                    for i in ioc_list
                ]
            all_rows.extend(def_rows)

    return all_rows


ADDON = AddonSpec(
    id="ioc-pusher",
    title="IOC Pusher",
    category="response",
    run=run,
    summary=(
        "Push IOC indicators to CrowdStrike Custom IOC API and/or Defender Indicators API. "
        "STAGE shows a dry-run preview; SUBMIT performs the live push."
    ),
    creds="FALCON_RW_CLIENT_ID + FALCON_RW_CLIENT_SECRET, DEFENDER_RW_CLIENT_ID + DEFENDER_RW_CLIENT_SECRET",
    tier="rw",
    params=(
        ParamSpec(
            "iocs",
            "str",
            "IOCs as type:value pairs (comma-separated)",
            required=True,
            help="e.g. sha256:abc123def456...,ip:1.2.3.4,domain:evil.com",
        ),
        ParamSpec(
            "platforms",
            "str",
            "Platforms to push to (comma-separated)",
            default="crowdstrike,defender",
            help="crowdstrike, defender, or both",
        ),
        ParamSpec(
            "action",
            "enum",
            "IOC action",
            choices=("detect", "block"),
            default="detect",
        ),
        ParamSpec(
            "expiration_days",
            "int",
            "Days until IOC expires",
            default=30,
        ),
        ParamSpec(
            "title",
            "str",
            "Human-readable label (Defender only)",
            default="",
        ),
    ),
)
