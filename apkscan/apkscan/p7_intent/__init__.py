"""Phase 7c: intent destination resolution (``intent_destination`` evidence)."""
from __future__ import annotations

from .intent import IntentResolver, IntentResult, IntentState, analyze_intent

__all__ = [
    "IntentResolver",
    "IntentResult",
    "IntentState",
    "analyze_intent",
]
