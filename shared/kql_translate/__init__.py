"""KQL bidirectional translator — Sentinel ↔ Defender XDR."""
from __future__ import annotations

from shared.kql_translate.translate import translate, TranslateResult

__all__ = ["translate", "TranslateResult"]
