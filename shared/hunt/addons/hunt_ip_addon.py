"""IP hunt across CrowdStrike hosts/alerts, Graph network/logons, and Sentinel logs."""
from shared.hunt.addons._common import build
from shared.hunt.hunts import hunt_ip

ADDON = build("hunt-ip", hunt_ip, "Hunt an IP address across detection sources.")
