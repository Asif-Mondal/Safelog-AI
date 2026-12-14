"""Stage 3: estimate how much we would send (cost + context-window check)."""

import math

CHARS_PER_TOKEN = 4  # rough rule of thumb for English-ish text


def estimate_tokens(text: str) -> int:
    return math.ceil(len(text) / CHARS_PER_TOKEN) if text else 0


def compare(raw_text: str, sent_text: str, budget: int = 4000) -> dict:
    raw, sent = estimate_tokens(raw_text), estimate_tokens(sent_text)
    saved = round(100 * (1 - sent / raw), 1) if raw else 0.0
    return {"raw_tokens": raw, "sent_tokens": sent, "saved_pct": saved, "budget": budget, "fits_budget": sent <= budget}
