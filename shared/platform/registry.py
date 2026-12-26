"""Platform registry — data only (spec 2026-10-08 section 3.1-3.3).

``PLATFORMS`` is the one table describing every platform client: its class, its
credential chains, tenant keys and the metadata the gates read. It never imports a
client module — ``spec.client`` is a ``"module:Class"`` string loaded lazily by
``PlatformSpec.load_client()`` — which is what removes the registry <-> client
import cycle. The resolver (``shared/platform/credentials.py``) takes a
``PlatformSpec`` as an argument and never imports this module; client ``from_env``
methods import it lazily inside the method.
"""
from __future__ import annotations

import importlib
from dataclasses import dataclass
from typing import Literal


@dataclass(frozen=True)
class PlatformSpec:
    name: str                    # registry key == AddonContext attribute name
    client: str                  # "shared.platform.graph:GraphClient"
    kind: Literal["msal", "falcon"]
    group: str | None            # specs with the same group share ONE resolution and ONE fallback warning
    prebuilt: bool               # True: AddonContext.from_env builds it. False: only ctx.client(name, write=True) builds it
    ctx_ro: tuple[tuple[str, ...], tuple[str, ...]]   # (preferred prefixes, fallback prefixes) for tier "ro"
    ctx_rw: tuple[tuple[str, ...], tuple[str, ...]]   # same, for tiers "rw" and "auto_rw"
    ctx_what: str                # label used in the ctx-style fallback warning
    client_chain: tuple[str, ...]      # prefixes handed to resolve_app_credentials by <Client>.from_env / FalconClient.create("ro")
    client_chain_rw: tuple[str, ...]   # same for FalconClient.create("rw"); () where unused
    write_chain: tuple[str, ...]       # strict chain for ctx.client(name, write=True); NEVER falls back to RO; () = not writable
    creds_service: str | None          # key accepted by ctx.creds()/ctx.app_for()
    creds_pair: tuple[str, str] | None  # (read prefix, write prefix)
    tenant_keys: tuple[str, ...]       # first non-empty wins (app mode and write clients)
    interactive_tenant_keys: tuple[str, ...]
    interactive_client_id_keys: tuple[str, ...]
    required_keys: tuple[str, ...]     # non-credential env keys that must be non-empty; "A|B" = either A or B
    hunt_dialect: str | None           # "graph_hunting" | "log_analytics" | "falcon" | None
    analyst_label: str                 # value of the frame Platform column
    route_name: str                    # api/hunt.py ?platform= value; "" = no route
    test_file: str                     # a tracked test file for the platform
    template_keys: tuple[str, ...]     # env keys that must appear as `KEY=` lines in a bundle template
    failback_chain: tuple[str, ...] = ()   # READS ONLY: prefixes tried in order after client_chain finds nothing; () = no failback

    def load_client(self) -> type:
        """Import and return the client class named by ``self.client`` (lazily)."""
        module, _, cls = self.client.partition(":")
        return getattr(importlib.import_module(module), cls)


# ── shared values (spec 3.3: "same as graph" etc.) ───────────────────────────

_MSAL_DEFENDER = "msal_defender"
_WHAT_DEFENDER = "Defender/Graph/ARM client"
_CTX_RO_DEFENDER = (("DEFENDER_RO",), ("DEFENDER_RW",))
_CTX_RW_DEFENDER = (("DEFENDER_RW",), ("DEFENDER_RO",))
_CHAIN_DEFENDER = ("DEFENDER_RO", "DEFENDER_RW")
_CHAIN_SENTINEL = ("SENTINEL_RO", "DEFENDER_RO", "DEFENDER_RW")
_TENANT_KEYS = ("DEFENDER_TENANT_ID", "AZURE_TENANT_ID")
_INTERACTIVE_TENANT_KEYS = ("AZURE_TENANT_ID", "DEFENDER_TENANT_ID")
_INTERACTIVE_CLIENT_ID_KEYS = ("DEFENDER_PUBLIC_CLIENT_ID", "AZURE_CLIENT_ID")
_NO_PAIRS: tuple[tuple[str, ...], tuple[str, ...]] = ((), ())

# Order = construction order (AddonContext.from_env iterates this tuple). Keep
# this order -- the msal group (graph, defender, arm), then sentinel_arm, then
# sentinel -- so warnings and confidential-app builds stay identical to the pre-registry code.
PLATFORMS: tuple[PlatformSpec, ...] = (
    PlatformSpec(
        name="graph",
        client="shared.platform.graph:GraphClient",
        kind="msal",
        group=_MSAL_DEFENDER,
        prebuilt=True,
        ctx_ro=_CTX_RO_DEFENDER,
        ctx_rw=_CTX_RW_DEFENDER,
        ctx_what=_WHAT_DEFENDER,
        client_chain=_CHAIN_DEFENDER,
        client_chain_rw=(),
        write_chain=("GRAPH_RW",),
        failback_chain=("DEFENDER_RO", "DEFENDER_RW", "GRAPH_RO", "GRAPH_RW"),
        creds_service="GRAPH",
        creds_pair=("GRAPH_RO", "GRAPH_RW"),
        tenant_keys=_TENANT_KEYS,
        interactive_tenant_keys=_INTERACTIVE_TENANT_KEYS,
        interactive_client_id_keys=_INTERACTIVE_CLIENT_ID_KEYS,
        required_keys=(),
        hunt_dialect="graph_hunting",
        analyst_label="Defender",
        route_name="defender",
        test_file="tests/test_platform_graph.py",
        template_keys=(
            "DEFENDER_RO_CLIENT_ID",
            "DEFENDER_RO_CLIENT_SECRET",
            "DEFENDER_RW_CLIENT_ID",
            "DEFENDER_RW_CLIENT_SECRET",
            "GRAPH_RO_CLIENT_ID",
            "GRAPH_RW_CLIENT_ID",
            "GRAPH_RW_CLIENT_SECRET",
        ),
    ),
    PlatformSpec(
        name="defender",
        client="shared.platform.defender:DefenderClient",
        kind="msal",
        group=_MSAL_DEFENDER,
        prebuilt=True,
        ctx_ro=_CTX_RO_DEFENDER,
        ctx_rw=_CTX_RW_DEFENDER,
        ctx_what=_WHAT_DEFENDER,
        client_chain=_CHAIN_DEFENDER,
        client_chain_rw=(),
        write_chain=("DEFENDER_RW",),
        creds_service="DEFENDER",
        creds_pair=("DEFENDER_RO", "DEFENDER_RW"),
        tenant_keys=_TENANT_KEYS,
        interactive_tenant_keys=_INTERACTIVE_TENANT_KEYS,
        interactive_client_id_keys=_INTERACTIVE_CLIENT_ID_KEYS,
        required_keys=(),
        hunt_dialect=None,
        analyst_label="",
        route_name="",
        test_file="tests/test_platform_defender.py",
        template_keys=("DEFENDER_RO_CLIENT_ID", "DEFENDER_RW_CLIENT_ID", "DEFENDER_BASE_URL"),
    ),
    PlatformSpec(
        name="arm",
        client="shared.platform.arm:ArmClient",
        kind="msal",
        group=_MSAL_DEFENDER,
        prebuilt=True,
        ctx_ro=_CTX_RO_DEFENDER,
        ctx_rw=_CTX_RW_DEFENDER,
        ctx_what=_WHAT_DEFENDER,
        client_chain=_CHAIN_DEFENDER,
        client_chain_rw=(),
        write_chain=("DEFENDER_RW",),
        creds_service=None,
        creds_pair=None,
        tenant_keys=_TENANT_KEYS,
        interactive_tenant_keys=_INTERACTIVE_TENANT_KEYS,
        interactive_client_id_keys=_INTERACTIVE_CLIENT_ID_KEYS,
        required_keys=(),
        hunt_dialect=None,
        analyst_label="",
        route_name="",
        test_file="tests/test_platform_arm.py",
        template_keys=("DEFENDER_RO_CLIENT_ID",),
    ),
    PlatformSpec(
        name="sentinel_arm",
        client="shared.platform.arm:ArmClient",
        kind="msal",
        group=None,
        prebuilt=True,
        # tier-independent: ctx_rw is the same value as ctx_ro
        ctx_ro=(("SENTINEL_RO",), ("DEFENDER_RO", "DEFENDER_RW")),
        ctx_rw=(("SENTINEL_RO",), ("DEFENDER_RO", "DEFENDER_RW")),
        ctx_what="Sentinel ARM client",
        client_chain=_CHAIN_SENTINEL,
        client_chain_rw=(),
        write_chain=(),
        creds_service=None,
        creds_pair=None,
        tenant_keys=_TENANT_KEYS,
        interactive_tenant_keys=_INTERACTIVE_TENANT_KEYS,
        interactive_client_id_keys=_INTERACTIVE_CLIENT_ID_KEYS,
        required_keys=(),
        hunt_dialect=None,
        analyst_label="",
        route_name="",
        test_file="tests/test_platform_arm.py",
        template_keys=("SENTINEL_RO_CLIENT_ID",),
    ),
    PlatformSpec(
        name="sentinel",
        client="shared.platform.sentinel:SentinelClient",
        kind="msal",
        group=None,
        prebuilt=True,
        ctx_ro=(("SENTINEL_RO", "DEFENDER_RO"), ("DEFENDER_RW",)),
        ctx_rw=(("DEFENDER_RW",), ("SENTINEL_RO", "DEFENDER_RO")),
        ctx_what="Sentinel client",
        client_chain=_CHAIN_SENTINEL,
        client_chain_rw=(),
        write_chain=(),
        creds_service="SENTINEL",
        creds_pair=("SENTINEL_RO", "DEFENDER_RO"),
        tenant_keys=_TENANT_KEYS,
        interactive_tenant_keys=_INTERACTIVE_TENANT_KEYS,
        interactive_client_id_keys=_INTERACTIVE_CLIENT_ID_KEYS,
        required_keys=("SENTINEL_WORKSPACE_ID|SENTINEL_WORKSPACES",),
        hunt_dialect="log_analytics",
        analyst_label="Sentinel",
        route_name="sentinel",
        test_file="tests/test_platform_sentinel.py",
        template_keys=(
            "SENTINEL_RO_CLIENT_ID",
            "SENTINEL_RO_CLIENT_SECRET",
            "SENTINEL_WORKSPACE_ID",
        ),
    ),
    PlatformSpec(
        name="falcon",
        client="shared.platform.falcon:FalconClient",
        kind="falcon",
        group=None,
        prebuilt=True,
        ctx_ro=(("FALCON_RO",), ("FALCON_RW",)),
        ctx_rw=(("FALCON_RW",), ("FALCON_RO",)),
        ctx_what="Falcon client",
        client_chain=("FALCON_RO", "FALCON_RW"),
        client_chain_rw=("FALCON_RW",),
        write_chain=("FALCON_RW",),
        creds_service="FALCON",
        creds_pair=("FALCON_RO", "FALCON_RW"),
        tenant_keys=(),
        interactive_tenant_keys=(),
        interactive_client_id_keys=(),
        required_keys=(),
        hunt_dialect="falcon",
        analyst_label="CrowdStrike",
        route_name="",
        test_file="tests/test_platform_falcon.py",
        template_keys=(
            "FALCON_RO_CLIENT_ID",
            "FALCON_RO_CLIENT_SECRET",
            "FALCON_RW_CLIENT_ID",
            "FALCON_RW_CLIENT_SECRET",
            "FALCON_CLOUD",
        ),
    ),
    # X-3: write-only, cross-tenant destination identity (not a tier-selected credential)
    PlatformSpec(
        name="sentinel_dest_arm",
        client="shared.platform.arm:ArmClient",
        kind="msal",
        group=None,
        prebuilt=False,
        ctx_ro=_NO_PAIRS,
        ctx_rw=_NO_PAIRS,
        ctx_what="",
        client_chain=(),
        client_chain_rw=(),
        write_chain=("SENTINEL_DEST_RW",),
        creds_service=None,
        creds_pair=None,
        tenant_keys=("SENTINEL_DEST_TENANT_ID",),
        interactive_tenant_keys=(),
        interactive_client_id_keys=(),
        required_keys=(),
        hunt_dialect=None,
        analyst_label="",
        route_name="",
        test_file="tests/test_platform_registry.py",
        template_keys=(
            "SENTINEL_DEST_TENANT_ID",
            "SENTINEL_DEST_RW_CLIENT_ID",
            "SENTINEL_DEST_RW_CLIENT_SECRET",
        ),
    ),
    # M-1: single credential family MAIL (no MAIL_RO_/MAIL_RW_ pair); tenant order is emailer.py's today
    PlatformSpec(
        name="mail",
        client="shared.platform.graph:GraphClient",
        kind="msal",
        group=None,
        prebuilt=False,
        ctx_ro=_NO_PAIRS,
        ctx_rw=_NO_PAIRS,
        ctx_what="",
        client_chain=(),
        client_chain_rw=(),
        write_chain=("MAIL",),
        creds_service=None,
        creds_pair=None,
        tenant_keys=("AZURE_TENANT_ID", "DEFENDER_TENANT_ID"),
        interactive_tenant_keys=(),
        interactive_client_id_keys=(),
        required_keys=(),
        hunt_dialect=None,
        analyst_label="",
        route_name="",
        test_file="tests/test_platform_registry.py",
        template_keys=("MAIL_CLIENT_ID", "MAIL_CLIENT_SECRET", "MAIL_RO_ALLOWED_DOMAINS"),
    ),
)


def get(name: str) -> PlatformSpec:
    """The spec registered under ``name``; ``ValueError("unknown platform 'x'")`` otherwise."""
    for spec in PLATFORMS:
        if spec.name == name:
            return spec
    raise ValueError(f"unknown platform {name!r}")


def names() -> tuple[str, ...]:
    """Every registered name, in construction order."""
    return tuple(spec.name for spec in PLATFORMS)
