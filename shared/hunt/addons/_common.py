"""Build hunt addons with validated pivots and a per-call HuntContext."""
from __future__ import annotations

from shared.addons.context import MissingCredentialsError
from shared.addons.inputs import AddonInputError
from shared.addons.spec import AddonSpec, ParamSpec
from shared.hunt.context import HuntContext


_PIVOTS = (
    ("upn", "User principal name"),
    ("hostname", "Hostname"),
    ("url", "URL / domain"),
    ("ip_address", "IP address"),
    ("file_hash", "File hash (SHA-256/SHA-1/MD5)"),
)


def pivot_params(primary: str | None) -> tuple[ParamSpec, ...]:
    params = [ParamSpec(name, "str", label, required=name == primary)
              for name, label in _PIVOTS]
    params.extend((
        ParamSpec("lookback_days", "int", "Look-back (days)", default=7),
        ParamSpec("window_start", "str", "Window start (ISO-8601, optional)"),
        ParamSpec("window_end", "str", "Window end (ISO-8601, blank = now)"),
    ))
    return tuple(params)


def build(addon_id: str, hunt_fn, summary: str) -> AddonSpec:
    primary = hunt_fn._hunt_primary

    async def run(ctx, *, upn: str = "", hostname: str = "", url: str = "",
                  ip_address: str = "", file_hash: str = "", lookback_days: int = 7,
                  window_start: str = "", window_end: str = ""):
        if ctx.graph is None and ctx.falcon is None and ctx.sentinel is None:
            detail = "; ".join(f"{name}: {reason}" for name, reason in sorted(ctx.missing.items())
                               if name in ("graph", "falcon", "sentinel"))
            raise MissingCredentialsError(
                f"{addon_id}: no hunting platform configured (GRAPH/FALCON/SENTINEL)"
                + (f" — {detail}" if detail else ""))

        hunt_ctx = HuntContext.from_globals(
            upn=upn, hostname=hostname, url=url, ip_address=ip_address,
            file_hash=file_hash, lookback_days=lookback_days,
            window_start=window_start, window_end=window_end,
        )
        if primary is None and not hunt_ctx.active_pivots():
            raise AddonInputError(f"{addon_id}: set at least one pivot")
        if addon_id == "hunt-lateral-movement" and not (
            hunt_ctx.upn or hunt_ctx.hostname or hunt_ctx.ip_address
        ):
            raise AddonInputError(
                f"{addon_id}: set at least one supported pivot (upn, hostname, ip_address)"
            )

        previous = ctx.hunt_ctx
        ctx.hunt_ctx = hunt_ctx
        try:
            return await hunt_fn(ctx, raise_errors=True)
        finally:
            ctx.hunt_ctx = previous

    return AddonSpec(
        id=addon_id, title=hunt_fn._hunt_name, category="hunt", tier="ro", run=run,
        summary=summary, params=pivot_params(primary),
        creds="FALCON_RO and/or DEFENDER_RO Graph hunting (+ SENTINEL_WORKSPACE_ID)",
    )
