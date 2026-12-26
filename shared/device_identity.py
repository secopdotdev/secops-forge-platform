"""shared/device_identity.py -- cross-platform hostname/device-id identifier surface (D-10).

This is the reusable, shared cross-platform identifier-parsing helper D-10 mandates:
a free-form pasted target list (hostnames and/or device IDs, delimited any which
way an operator happens to paste them, D-09) tokenizes into individual identifiers
here. It consumes ``shared.resolve.classify()`` for identifier classification
rather than reimplementing it -- classification stays in ``shared/resolve.py``;
this module owns tokenization (14-01) and, as of 14-02, the cross-platform
resolution facade.

``resolve_targets()`` is D-10's shared cross-platform identity surface: it fans a
mixed hostname/device-id/AID token list out across BOTH Defender and CrowdStrike
providers, in every selected tenant, and applies one of the two operator-selectable
multi-tenant match modes D-08 specifies. Mode selection (``fan-out`` vs
``most-recent``) is a plain caller-supplied argument here -- the dotenv-default-
plus-Web-UI-per-run-override shape D-26 requires is wired by a later plan, not by
this module.

**D-10's scope boundary for THIS phase:** build the shared facade with full tests
and wire *only* ``incident-response/defender-rtr-script.py`` to it (14-02 task 3).
Every existing caller of ``shared/resolve.py`` --
``incident-response/falcon-rtr-run.py``, ``incident-response/falcon-contain-device.py``,
``incident-response/defender-machine-action.py``, ``incident-response/disable-entra-user.py``,
and the hunt/investigation paths -- keeps calling ``shared.resolve`` directly,
unchanged. Retrofitting them onto this facade is deferred to its own later phase.
"""
from __future__ import annotations

import asyncio
import re
from dataclasses import dataclass
from typing import Iterable, Literal, Optional

from shared.resolve import Provider, build_device_providers, classify

# Case-insensitive column labels that mark a first line as a header row, NOT data
# (D-09). Matched after per-token quote-stripping and lowercasing.
_HEADER_LABELS: frozenset[str] = frozenset({
    "hostname", "host", "device_id", "deviceid", "device", "machine_id", "machineid",
    "computer", "computername", "fqdn", "name", "target",
})

# Splits an entire (post-header-removal) blob into raw tokens: newlines, commas,
# semicolons, tabs, and runs of spaces are all token boundaries.
_TOKEN_SPLIT_RE = re.compile(r"[\n,;\t ]+")

# Splits a SINGLE line only (no newline in the character class) -- used just to
# decide whether that one line's own tokens are all header labels.
_LINE_TOKEN_SPLIT_RE = re.compile(r"[,;\t ]+")


def _strip_quotes(token: str) -> str:
    token = token.strip()
    if len(token) >= 2 and token[0] == token[-1] and token[0] in ("'", '"'):
        return token[1:-1].strip()
    return token


def _is_header_line(line: str) -> bool:
    """True when EVERY token on this one line is a known column label."""
    tokens = [t for t in (tok.strip() for tok in _LINE_TOKEN_SPLIT_RE.split(line)) if t]
    if not tokens:
        return False
    return all(_strip_quotes(t).lower() in _HEADER_LABELS for t in tokens)


def parse_target_tokens(raw: str) -> tuple[str, ...]:
    """Tokenize a free-form pasted target list (D-09).

    Splits on newlines, commas, semicolons, tabs and runs of spaces; strips
    surrounding single or double quotes and surrounding whitespace from each
    token; drops empty tokens; de-duplicates while preserving first-seen order;
    and drops a leading header row -- the first non-empty LINE is discarded only
    when every one of its own tokens is a known column label. A first line
    containing any token outside that set is data and is kept.
    """
    lines = raw.split("\n")
    first_nonempty_idx = next((i for i, ln in enumerate(lines) if ln.strip() != ""), None)
    if first_nonempty_idx is not None and _is_header_line(lines[first_nonempty_idx]):
        remaining_lines = lines[:first_nonempty_idx] + lines[first_nonempty_idx + 1:]
    else:
        remaining_lines = lines

    body = "\n".join(remaining_lines)
    raw_tokens = [t for t in _TOKEN_SPLIT_RE.split(body) if t.strip()]
    cleaned = [t for t in (_strip_quotes(tok) for tok in raw_tokens) if t]

    seen: set[str] = set()
    out: list[str] = []
    for t in cleaned:
        if t not in seen:
            seen.add(t)
            out.append(t)
    return tuple(out)


# ── Cross-platform resolution facade (D-10, 14-02) ──────────────────────────

MultiTenantMode = Literal["fan-out", "most-recent"]
"""D-08's two operator-selectable multi-tenant match modes. ``fan-out`` acts on
every match; ``most-recent`` auto-picks the candidate with the greatest
``last_seen`` and discloses every rejected candidate. Caller-supplied only --
the dotenv-default-plus-Web-UI-override wiring (D-26) lands in a later plan."""


@dataclass(frozen=True)
class IdentityCandidate:
    """One concrete match for a token, on one platform, in one tenant.

    Deliberately a plain dataclass (not ``shared.resolve.ResolvedIdentity``)
    even though the fields largely mirror it -- this facade's own
    ``TargetResolution.chosen``/``rejected`` disclosure shape is a distinct,
    cross-platform contract this module owns, not a re-export of
    ``shared/resolve.py``'s single-platform-fan-out result type.
    """

    platform: str
    tenant_id: str
    tenant_name: str
    native_id: str
    label: str
    last_seen: Optional[str] = None


@dataclass(frozen=True)
class TargetResolution:
    """The per-token outcome of :func:`resolve_targets`.

    ``chosen`` is what the caller acts on. ``rejected`` is only ever
    non-empty in ``most-recent`` mode (D-08's disclosure requirement -- every
    candidate NOT picked must reach the STAGE preview before any
    acknowledgment). ``errors`` names the token when zero providers matched
    it -- never an exception. ``degraded_sources`` names every provider that
    raised/errored while resolving this token, kept distinct from a provider
    that searched cleanly and found nothing (D-11's proceed-on-partial-failure
    premise: an errored source never masquerades as a clean no-match, and the
    resolution still succeeds if another provider matched).
    """

    raw_token: str
    kind: str
    chosen: tuple[IdentityCandidate, ...]
    rejected: tuple[IdentityCandidate, ...]
    errors: tuple[str, ...]
    degraded_sources: tuple[str, ...]


_ALL_PLATFORMS: tuple[str, ...] = ("defender", "falcon")


def _platforms_for_kind(kind: str) -> tuple[str, ...]:
    """Which platform(s) a classified token can resolve against.

    A ``defender_id``-classified token only ever probes Defender providers; a
    ``falcon_aid``-classified token only ever probes the Falcon provider --
    querying the other platform for either would be a wasted network round
    trip that can never match (a 40-hex Defender machine id will never equal
    a 32-hex Falcon AID). Every other kind (hostname/fqdn/ambiguous) fans out
    to both, matching ``shared.resolve.Classification.resolve_device``'s own
    device-kind set (``shared/resolve.py::DEVICE_KINDS``).
    """
    if kind == "defender_id":
        return ("defender",)
    if kind == "falcon_aid":
        return ("falcon",)
    return _ALL_PLATFORMS


def _select_providers(
    providers: Iterable[Provider], *, kind: str, platforms: Optional[Iterable[str]],
) -> list[Provider]:
    """Filter the full provider list down to the ones this token's
    classification (and the caller's optional ``platforms`` restriction) can
    ever match, by ``source_name`` prefix (``"defender/..."``/``"falcon/..."`` --
    the same convention ``shared.resolve.bind_provider`` already establishes)."""
    allowed = set(_platforms_for_kind(kind))
    if platforms is not None:
        allowed &= set(platforms)
    return [
        p for p in providers
        if any(getattr(p, "source_name", "").startswith(f"{plat}/") for plat in allowed)
    ]


def _most_recent_key(candidate: IdentityCandidate) -> tuple[bool, str]:
    """Primary ordering key for D-08's most-recent auto-pick.

    A candidate WITH a real ``last_seen`` always outranks one without --
    ``last_seen=None`` is never chosen over a candidate that has one. Among
    candidates that do have one, a later ISO-8601 ``last_seen`` string
    outranks an earlier one (plain string comparison is correct here: every
    ``last_seen`` value is ISO-8601, which sorts lexicographically in
    chronological order).

    This key alone is ambiguous on a genuine ``last_seen`` tie -- see
    :func:`_pick_most_recent`, which resolves that deterministically rather
    than leaving it to whatever order the providers happened to fan out in.
    """
    return (candidate.last_seen is not None, candidate.last_seen or "")


def _pick_most_recent(candidates: Iterable[IdentityCandidate]) -> IdentityCandidate:
    """Select the single most-recent candidate, with a deterministic,
    provider-order-independent tie-break.

    Candidates are first sorted ascending on ``(tenant_id, native_id)`` --
    never on the providers' own fan-out/iteration order. ``max()`` over that
    already-sorted sequence, keyed on :func:`_most_recent_key`, only replaces
    its running best on a STRICTLY greater key, so on a true ``last_seen``
    tie it keeps the FIRST candidate it encountered -- i.e. the
    lexicographically smallest ``(tenant_id, native_id)`` among the tied
    candidates, exactly D-08's specified tie-break, regardless of which order
    the input list arrived in.
    """
    ordered = sorted(candidates, key=lambda c: (c.tenant_id, c.native_id))
    return max(ordered, key=_most_recent_key)


async def resolve_targets(
    tokens: Iterable[str],
    *,
    providers: Optional[Iterable[Provider]] = None,
    mode: MultiTenantMode = "most-recent",
    platforms: Optional[Iterable[str]] = None,
    tenant_ids: Optional[Iterable[str]] = None,
) -> tuple[TargetResolution, ...]:
    """Resolve a mixed hostname/device-id/AID token list across both
    platforms, in every selected tenant, under one of D-08's two multi-tenant
    match modes (D-10's cross-platform facade).

    ``providers`` defaults to ``shared.resolve.build_device_providers()`` when
    None, so a caller never has to construct providers itself -- it consumes
    that function (and ``classify()``) rather than reimplementing
    classification or provider construction.

    Mode ``fan-out``: every matched candidate for a token becomes a chosen
    target; ``rejected`` is empty. Mode ``most-recent`` (D-08's Phase-8-style
    auto-pick, generalized cross-platform and cross-tenant): the single
    candidate :func:`_pick_most_recent` selects becomes ``chosen``, and every
    other candidate lands in ``rejected`` so the STAGE preview can disclose
    it before either operator acknowledgment.

    This deliberately deviates from ``shared/resolve.py::require_unique(destructive=True)``'s
    repo-wide refuse-on-ambiguous invariant for THIS caller only -- exactly as
    the earlier change did for ``falcon-rtr-script`` (see
    ``incident-response/falcon-rtr-run.py::_resolve_hostnames_for_script``).
    The deviation is safety-gated: it is only ever safe because every rejected
    candidate reaches the STAGE preview, disclosed with its tenant and
    ``last_seen``, before any acknowledgment -- never a silent auto-pick.

    A single unresolvable token (zero matches, or every provider erroring)
    never raises -- it lands in that token's own ``TargetResolution.errors``
    so one bad token can't abort resolution of the rest of the list.

    fix-289: ``tenant_ids``, when given AND ``providers`` is not explicitly
    supplied, scopes the default provider fan-out to only those tenants (via
    ``build_device_providers(tenant_ids=...)``) -- a caller with an
    operator-selected tenant scope should never issue a live lookup call
    against a tenant outside it. Ignored when ``providers`` is passed explicitly,
    since the caller already controls scope in that case.
    """
    if providers is None:
        providers = build_device_providers(tenant_ids=tenant_ids)
    providers = list(providers)

    async def _resolve_one(token: str) -> TargetResolution:
        cls = classify(token)
        selected = _select_providers(providers, kind=cls.kind, platforms=platforms)
        if not selected:
            return TargetResolution(
                raw_token=token, kind=cls.kind, chosen=(), rejected=(),
                errors=(f"no provider available to resolve {token!r}",), degraded_sources=(),
            )

        outcomes = await asyncio.gather(*(p(token, cls) for p in selected))

        degraded: list[str] = []
        seen: dict[tuple[str, str, str], IdentityCandidate] = {}
        for oc in outcomes:
            if oc.status == "error":
                degraded.append(oc.source)
                continue
            for m in oc.matches:
                key = (m.platform, m.tenant_id, m.native_id)
                if key not in seen:
                    seen[key] = IdentityCandidate(
                        platform=m.platform, tenant_id=m.tenant_id, tenant_name=m.tenant_name,
                        native_id=m.native_id, label=m.label, last_seen=m.last_seen,
                    )
        candidates = list(seen.values())

        if not candidates:
            return TargetResolution(
                raw_token=token, kind=cls.kind, chosen=(), rejected=(),
                errors=(f"0 targets matched {token!r} across {len(outcomes)} source(s) searched",),
                degraded_sources=tuple(degraded),
            )

        if mode == "fan-out":
            return TargetResolution(
                raw_token=token, kind=cls.kind, chosen=tuple(candidates), rejected=(),
                errors=(), degraded_sources=tuple(degraded),
            )

        picked = _pick_most_recent(candidates)
        rejected = tuple(c for c in candidates if c != picked)
        return TargetResolution(
            raw_token=token, kind=cls.kind, chosen=(picked,), rejected=rejected,
            errors=(), degraded_sources=tuple(degraded),
        )

    return tuple(await asyncio.gather(*(_resolve_one(t) for t in tokens)))


__all__ = [
    "parse_target_tokens",
    "MultiTenantMode",
    "IdentityCandidate",
    "TargetResolution",
    "resolve_targets",
]
