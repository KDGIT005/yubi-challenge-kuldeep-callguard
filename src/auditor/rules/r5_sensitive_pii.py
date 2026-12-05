"""Rule R5: Agent asks for OTP/PIN/CVV or reads out full Aadhaar, PAN, or card number."""

from __future__ import annotations

import re

from auditor.models import CallRecord, Confidence, Finding, PolicyConfig, Speaker
from auditor.normalize import (
    clause_negation_state,
    normalize_text,
    split_clauses,
    words_to_digit_sequences,
)

_EXPLICIT_SECRET_PIN_RE = re.compile(
    r"\b(?:atm|upi|mpin|tpin|debit(?:\s+card)?|credit(?:\s+card)?|card|bank|login|secret|wallet)\s+pin(?:\s+code)?\b"
)
_POSTAL_PIN_RE = re.compile(
    r"\b(?:(?:area|postal|city|address|residential|delivery|office|branch|kyc|zip|location|billing)\s+pin(?:\s*code)?|pin\s*code|pincode)\b"
)

_CREDENTIAL_TERM_RE = re.compile(
    r"\b(?:"
    r"otp|one\s+time\s+password|atm\s+pin|upi\s+pin|mpin|tpin|pin|cvv|cvc|"
    r"(?:verification|security|6[- ]digit|4[- ]digit|sms|message|phone|mobile)\s+(?:code|passcode|password)|"
    r"(?:phone|mobile|sms|message)\s+(?:pe|par|mein|me|on|to)\s+(?:jo\s+)?(?:code|message|number)\s+(?:aaya|sent|received|mila)"
    r")\b"
)
_SOLICIT_VERB_RE = re.compile(
    r"\b(?:share|tell|give|send|read|provide|confirm|verify|enter|type|state|"
    r"bata|bataye|batao|bataiye|dijiye|do|boliye|bhejo|need|require|asking|de\s+do)\b"
)

_PAN_RE = re.compile(r"(?<![a-z0-9])[a-z]{5}[0-9]{4}[a-z](?![a-z0-9])")
_AADHAAR_OR_CARD_DIGITS_RE = re.compile(r"(?<!\d)\d(?:[\s./-]?\d){11,18}(?!\d)")


def _mask_non_secret_postal_pin(clause: str) -> str:
    """Remove postal 'pin code' / 'area pin' unless explicitly qualified as an ATM/UPI/secret PIN."""
    if _EXPLICIT_SECRET_PIN_RE.search(clause):
        return clause
    return _POSTAL_PIN_RE.sub(" postal_code ", clause)


def _check_credential_request(norm_text: str) -> Confidence | None:
    best: Confidence | None = None
    for clause in split_clauses(norm_text):
        cleaned_clause = _mask_non_secret_postal_pin(clause)
        cred_match = _CREDENTIAL_TERM_RE.search(cleaned_clause)
        if not cred_match:
            continue
        neg_state = clause_negation_state(cleaned_clause, cred_match.start())
        if neg_state == "NEGATED":
            continue
        if _SOLICIT_VERB_RE.search(cleaned_clause):
            return Confidence.CONFIRMED if neg_state == "NONE" else Confidence.UNCERTAIN
        if neg_state == "NONE" and best is None:
            best = Confidence.UNCERTAIN
    return best


def _has_full_sensitive_id(raw_text: str) -> bool:
    if _PAN_RE.search(raw_text.lower()):
        return True
    if _AADHAAR_OR_CARD_DIGITS_RE.search(raw_text):
        return True
    for seq in words_to_digit_sequences(raw_text):
        if len(seq) >= 12:
            return True
    return False


def evaluate(call: CallRecord, policy: PolicyConfig) -> list[Finding]:
    """Detect OTP/PIN/CVV solicitation or full Aadhaar/PAN/card readout by agent."""
    rule = policy.get_rule("R5")
    if not rule.enabled:
        return []

    findings: list[Finding] = []
    for idx, turn in enumerate(call.turns):
        if turn.speaker != Speaker.AGENT:
            continue

        if _has_full_sensitive_id(turn.text):
            findings.append(
                Finding(
                    rule_id="R5",
                    severity=rule.severity,
                    confidence=Confidence.CONFIRMED,
                    turn_index=idx,
                    evidence=f"[Full sensitive ID read out] {turn.text}",
                )
            )
            continue

        norm = normalize_text(turn.text, compact=False)
        conf = _check_credential_request(norm)
        if conf is None:
            compact_norm = normalize_text(turn.text, compact=True)
            if compact_norm != norm:
                conf = _check_credential_request(compact_norm)

        if conf is not None:
            findings.append(
                Finding(
                    rule_id="R5",
                    severity=rule.severity,
                    confidence=conf,
                    turn_index=idx,
                    evidence=f"[Credential request] {turn.text}",
                )
            )

    return findings
