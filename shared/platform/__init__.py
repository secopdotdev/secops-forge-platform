"""Typed platform clients for the SOC scripting framework."""
from __future__ import annotations

from shared.platform import credentials, registry
from shared.platform.arm import ArmClient
from shared.platform.defender import DefenderClient
from shared.platform.falcon import FalconClient
from shared.platform.graph import GraphClient
from shared.platform.sentinel import SentinelClient

__all__ = [
    "ArmClient",
    "DefenderClient",
    "FalconClient",
    "GraphClient",
    "SentinelClient",
    "credentials",
    "registry",
]
