"""Host hunt across CrowdStrike hosts/alerts, Graph Device tables, and Sentinel events."""
from shared.hunt.addons._common import build
from shared.hunt.hunts import hunt_host

ADDON = build("hunt-host", hunt_host, "Hunt a hostname across CrowdStrike, Defender, and Sentinel.")
