"""PII redaction utilities to guarantee zero raw PII in DB, logs, or reports (I6)."""

from __future__ import annotations

import hashlib
import re

from auditor.normalize import words_to_digit_sequences

# Email addresses
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")

# Aadhaar: 12 digits (continuous or grouped with spaces, hyphens, dots, or slashes)
_AADHAAR_RE = re.compile(r"(?<!\d)\d(?:[\s./-]?\d){11}(?!\d)")

# PAN: 5 letters, 4 digits, 1 letter
_PAN_RE = re.compile(r"(?<![A-Za-z0-9])[A-Za-z]{5}[0-9]{4}[A-Za-z](?![A-Za-z0-9])")

# Payment Card: 13 to 19 digits (continuous or grouped with spaces, hyphens, dots, or slashes)
_CARD_RE = re.compile(r"(?<!\d)\d(?:[\s./-]?\d){12,18}(?!\d)")

# Indian mobile / phone: optional +91/0 followed by 10 digits starting 6-9
_PHONE_RE = re.compile(r"(?<!\d)(?:\+?91[\s.-]?|0)?[6-9]\d{4}[\s.-]?\d{5}(?!\d)")

# Loan / bank account / customer ID numbers (5+ chars/digits when preceded by loan/account context)
_ACCOUNT_LOAN_RE = re.compile(
    r"(?i)\b((?:loan|account|acct|a/c|customer|cust|cif|lan)(?:\s*(?:number|no\.?|id|#))?(?:\s*(?:[:=]|#)|\s+(?:is|hai))?\s*)"
    r"([A-Za-z]{0,5}\d{5,18}|\d{5,18})\b"
)

# Credential values next to OTP / PIN / CVV keywords (supports Hinglish fillers & reversed order)
_CREDENTIAL_FORWARD_RE = re.compile(
    r"(?i)(?<!area\s)(?<!postal\s)(?<!city\s)(?<!address\s)(?<!delivery\s)"
    r"\b(otp|(?:atm|upi|secret|card|bank|login|wallet)\s+pin(?:\s*code)?|mpin|tpin|(?<!\w)pin(?!\s*code)|cvv|cvc|passcode)\b"
    r"((?:\s+(?:is|hai|was|aapka|apka|your|my|the|number|no\.?|code|ka|ki|ke))*\s*[:=]?\s*)"
    r"(\d[\d\s-]{2,8}\d|\d{3,8})\b"
)
_CREDENTIAL_REVERSE_RE = re.compile(
    r"(?i)\b(\d{3,8})\b(\s+(?:is|hai|was|aapka|apka|your|my|the|as)?\s*(?:aapka|apka|your|my|the)?\s*"
    r"\b(?:otp|(?:atm|upi|secret|card|bank|login|wallet)\s+pin(?:\s*code)?|mpin|tpin|pin(?!\s*code)|cvv|cvc|passcode)\b)"
)
_CODE_VALUE_RE = re.compile(
    r"(?i)\b((?:verification|security|sms|phone|mobile)\s+code(?:\s+(?:is|hai|:|=))?\s*)"
    r"(\d{4,8})\b"
)

# Spoken digit words near sensitive keywords
_SPOKEN_DIGIT_WORD = (
    r"(?:zero|oh|shunya|one|ek|two|do|three|teen|tin|four|char|chaar|"
    r"five|paanch|panch|six|chhah|chhe|che|seven|saat|sat|eight|aath|ath|nine|nau)"
)
_SPOKEN_CREDENTIAL_RE = re.compile(
    rf"(?i)\b(otp|pin|cvv)\b(\s+(?:is|hai|aapka|number|code)?\s*)((?:{_SPOKEN_DIGIT_WORD}\b[\s,-]*){{3,8}})"
)
_SPOKEN_LONG_NUMBER_RE = re.compile(
    rf"(?i)\b(?:{_SPOKEN_DIGIT_WORD}\b[\s,-]*){{10,19}}"
)


def mask_pii(text: str) -> str:
    """Redact Aadhaar, PAN, card, phone, email, loan/account IDs, and OTP/PIN/CVV values."""
    if not text:
        return text

    masked = _CREDENTIAL_FORWARD_RE.sub(r"\1\2[REDACTED_CREDENTIAL]", text)
    masked = _CREDENTIAL_REVERSE_RE.sub(r"[REDACTED_CREDENTIAL]\2", masked)
    masked = _CODE_VALUE_RE.sub(r"\1[REDACTED_CREDENTIAL]", masked)
    masked = _SPOKEN_CREDENTIAL_RE.sub(r"\1\2[REDACTED_CREDENTIAL]", masked)
    masked = _EMAIL_RE.sub("[REDACTED_EMAIL]", masked)
    masked = _PAN_RE.sub("[REDACTED_PAN]", masked)
    # Mask card numbers (13-19 digits) before Aadhaar (12 digits) and phone (10 digits)
    masked = _CARD_RE.sub("[REDACTED_CARD]", masked)
    masked = _AADHAAR_RE.sub("[REDACTED_AADHAAR]", masked)
    masked = _ACCOUNT_LOAN_RE.sub(r"\1[REDACTED_ACCOUNT]", masked)
    masked = _PHONE_RE.sub("[REDACTED_PHONE]", masked)
    masked = _SPOKEN_LONG_NUMBER_RE.sub("[REDACTED_SPOKEN_DIGITS]", masked)
    return masked


def mask_identifier(identifier: str) -> str:
    """Mask PII inside call_id/agent_id while preserving uniqueness for idempotency (I4, I6)."""
    masked = mask_pii(identifier)
    if masked == identifier:
        return identifier
    digest = hashlib.sha256(identifier.encode("utf-8", errors="replace")).hexdigest()[:8]
    return f"{masked}_{digest}"


def contains_raw_pii(text: str) -> bool:
    """Return True if raw unmasked PII covered by mask_pii is present."""
    if not text:
        return False
    if _EMAIL_RE.search(text):
        return True
    if _PAN_RE.search(text):
        return True
    if _CARD_RE.search(text):
        return True
    if _AADHAAR_RE.search(text):
        return True
    if _PHONE_RE.search(text):
        return True
    if _ACCOUNT_LOAN_RE.search(text):
        return True
    if _CREDENTIAL_FORWARD_RE.search(text) or _CREDENTIAL_REVERSE_RE.search(text) or _CODE_VALUE_RE.search(text):
        return True
    for seq in words_to_digit_sequences(text):
        if len(seq) >= 10:
            return True
    return False
