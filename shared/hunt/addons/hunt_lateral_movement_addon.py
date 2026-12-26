"""Lateral movement hunt across CrowdStrike tactics, Graph events, and Sentinel logons."""
from shared.hunt.addons._common import build
from shared.hunt.hunts import hunt_lateral_movement

ADDON = build("hunt-lateral-movement", hunt_lateral_movement,
              "Hunt lateral movement for the selected pivots.")
