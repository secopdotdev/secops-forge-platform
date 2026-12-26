"""Hash hunt across CrowdStrike alerts, Graph file/process/image, and Sentinel logs."""
from shared.hunt.addons._common import build
from shared.hunt.hunts import hunt_hash

ADDON = build("hunt-hash", hunt_hash, "Hunt a file hash across detection sources.")
