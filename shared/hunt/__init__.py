"""Threat-hunting engine — importable hunt logic for threat_hunting.ipynb.

Notebook cells call these; the heavy code lives here, tested under tests/.
"""
from .context import HuntContext, clean_ioc, parse_dt
from .notebook import print_availability, interactive_login
from .hunts import (HUNTS, hunt_identity, hunt_host, hunt_url, hunt_ip,
                    hunt_hash, hunt_alerts_rollup, hunt_lateral_movement)
from .normalize import normalize_results, NORM_COLS
from .analysis import first_last_seen, render_timeline, expand_from_results
from .smart import smart_search, resolve_primary_host_for_upn
from .render import render_artifact_tables

__all__ = [
    "HuntContext", "clean_ioc", "parse_dt", "print_availability", "interactive_login",
    "HUNTS", "hunt_identity", "hunt_host", "hunt_url", "hunt_ip", "hunt_hash",
    "hunt_alerts_rollup", "hunt_lateral_movement",
    "normalize_results", "NORM_COLS",
    "first_last_seen", "render_timeline", "expand_from_results",
    "smart_search", "resolve_primary_host_for_upn", "render_artifact_tables",
]
