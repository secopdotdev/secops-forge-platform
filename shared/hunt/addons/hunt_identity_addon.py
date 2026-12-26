"""Identity hunt across CrowdStrike alerts, Graph logon/email, and Sentinel sign-ins."""
from shared.hunt.addons._common import build
from shared.hunt.hunts import hunt_identity

ADDON = build("hunt-identity", hunt_identity, "Hunt a user principal name across detection sources.")
