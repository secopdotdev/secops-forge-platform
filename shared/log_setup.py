"""Shared logging-setup helpers (used by server.py and run.py)."""
from __future__ import annotations

import logging

# Third-party loggers that flood the file log at DEBUG/INFO (and msal.oauth2cli.authcode logs the
# interactive authorize URL at INFO). Our own loggers keep the root level.
NOISY_THIRD_PARTY = ("msal", "httpcore", "httpx", "urllib3")


def cap_third_party_loggers(level: int = logging.WARNING) -> None:
    """Cap noisy third-party loggers at ``level`` (WARNING) regardless of the root level."""
    for name in NOISY_THIRD_PARTY:
        logging.getLogger(name).setLevel(level)
