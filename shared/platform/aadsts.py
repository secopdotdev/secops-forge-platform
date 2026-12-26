"""The one AADSTS error-code pattern for the platform (ENV-02 M-2). Shared by spn_discovery and the health probe module.

``[0-9]`` keeps the capture ASCII; ``(?!\\d)`` stops the run before any Unicode decimal digit (category Nd),
so ``AADSTS70001612`` (8 digits) and ``AADSTS700016`` followed by a Unicode digit never yield a code.
"""
from __future__ import annotations

import re

AADSTS_CODE = re.compile(r"AADSTS([0-9]{4,7})(?!\d)")
