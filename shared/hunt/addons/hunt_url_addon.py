"""URL hunt across CrowdStrike alerts, Graph network/email, and Sentinel DNS/security logs."""
from shared.hunt.addons._common import build
from shared.hunt.hunts import hunt_url

ADDON = build("hunt-url", hunt_url, "Hunt a URL or domain across detection sources.")
