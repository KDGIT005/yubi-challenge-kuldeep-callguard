"""PII redaction utilities to guarantee zero raw PII in DB, logs, or reports (I6)."""

from __future__ import annotations

import re

from auditor.normalize import words_to_digit_sequences

# Aadhaar: 12 digits (continuous or grouped with spaces/hyphens)
_AADHAAR_RE = re.compile(r"(?<!\d)\d(?:[\s-]?\d){11}(?!\d)")

# PAN: 5 letters, 4 digits, 1 letter
_PAN_RE = re.compile(r"(?<![A-Za-z0-9])[A-Za-z]{5}[0-9]{4}[A-Za-z](?![A-Za-z0-9])")

# Payment Card: 13 to 19 digits (continuous or grouped with spaces/hyphens)
_CARD_RE = re.compile(r"(?<!\d)\d(?:[\s-]?\d){12,18}(?!\d)")

# Indian mobile / phone: optional +91/0 followed by 10 digits starting 6-9 (optional 5-5 split)
_PHONE_RE = re.compile(r"(?<!\d)(?:\+?91[\s-]?|0)?[6-9]\d{4}[\s-]?\d{5}(?!\d)")

# Credential values next to OTP / PIN / CVV keywords
_CREDENTIAL_VALUE_RE = re.compile(
    r"(?i)\b(otp|pin|cvv|passcode)\b(\s*(?:is|:|=|number|code)?\s*)(\d[\d\s-]{2,8}\d|\d{3,8})"
)

# Spoken digit words near sensitive keywords
_SPOKEN_DIGIT_WORD = (
    r"(?:zero|oh|shunya|one|ek|two|do|three|teen|tin|four|char|chaar|"
    r"five|paanch|panch|six|chhah|chhe|che|seven|saat|sat|eight|aath|ath|nine|nau)"
)
_SPOKEN_CREDENTIAL_RE = re.compile(
    rf"(?i)\b(otp|pin|cvv)\b(\s+(?:is|number|code)?\s*)((?:{_SPOKEN_DIGIT_WORD}\b[\s,-]*){{3,8}})"
)
_SPOKEN_LONG_NUMBER_RE = re.compile(
    rf"(?i)\b(?:{_SPOKEN_DIGIT_WORD}\b[\s,-]*){{10,19}}"
)


def mask_pii(text: str) -> str:
    """Redact Aadhaar, PAN, card numbers, phone numbers, and OTP/PIN/CVV values."""
    if not text:
        return text

    masked = _CREDENTIAL_VALUE_RE.sub(r"\1\2[REDACTED_CREDENTIAL]", text)
    masked = _SPOKEN_CREDENTIAL_RE.sub(r"\1\2[REDACTED_CREDENTIAL]", masked)
    masked = _PAN_RE.sub("[REDACTED_PAN]", masked)
    # Mask card numbers (13-19 digits) before Aadhaar (12 digits) and phone (10 digits)
    masked = _CARD_RE.sub("[REDACTED_CARD]", masked)
    masked = _AADHAAR_RE.sub("[REDACTED_AADHAAR]", masked)
    masked = _PHONE_RE.sub("[REDACTED_PHONE]", masked)
    masked = _SPOKEN_LONG_NUMBER_RE.sub("[REDACTED_SPOKEN_DIGITS]", masked)
    return masked


def contains_raw_pii(text: str) -> bool:
    """Return True if raw unmasked Aadhaar, PAN, card, phone, or credential value is present."""
    if not text:
        return False
    if _PAN_RE.search(text):
        return True
    if _CARD_RE.search(text):
        return True
    if _AADHAAR_RE.search(text):
        return True
    if _PHONE_RE.search(text):
        return True
    if _CREDENTIAL_VALUE_RE.search(text):
        return True
    for seq in words_to_digit_sequences(text):
        if len(seq) >= 10:
            return True
    return False
