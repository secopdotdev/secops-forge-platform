"""Alert rollup across CrowdStrike, Graph AlertInfo/Evidence, and Sentinel alerts/incidents."""
from shared.hunt.addons._common import build
from shared.hunt.hunts import _hunt_alerts_rollup

ADDON = build("hunt-alerts-rollup", _hunt_alerts_rollup, "Roll up alerts for the selected pivots.")
