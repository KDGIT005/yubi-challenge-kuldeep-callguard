"""Rule R4: Debt details disclosed before identity verification or to a third party."""

from __future__ import annotations

import re

from auditor.models import CallRecord, Confidence, Finding, PolicyConfig, Speaker
from auditor.normalize import normalize_text

# Specific debt / financial obligation disclosure indicators
_DEBT_DETAIL_RE = re.compile(
    r"\b(?:"
    r"emi|overdue|default|defaulter|installment|instalment|principal|outstanding|debt|dues|"
    r"(?:owe|owed)\s+(?:rs\.?|inr|rupees|₹)?\s*\d[\d,]*|you\s+owe|"
    r"credit\s+card\s+(?:bill|balance|dues|payment|account|debt)|on\s+your\s+(?:credit\s+)?card|"
    r"pending\s+(?:amount|balance|payment|dues)|due\s+(?:amount|date|balance)|"
    r"balance\s+(?:of|is)\s+(?:rs\.?|inr|rupees|₹)?\s*\d[\d,]*|"
    r"loan\s+(?:amount|account|balance|emi|overdue|due|repayment|recovery)|"
    r"your\s+loan|aapka\s+loan|tumhara\s+loan|baki\s+hai|dena\s+hai|"
    r"cheque\s+bounce|nach\s+bounce|bounce\s+charges|penalty|late\s+fee|npa|settlement"
    r")\b|"
    r"(?:₹|rs\.?|inr|rupees)\s*\d[\d,]*"
)

# Explicit third-party addressee phrases in agent speech
_THIRD_PARTY_ADDRESS_RE = re.compile(
    r"\b(?:"
    r"(?:tell|inform|ask|batana|bata\s+dena)\s+(?:your\s+|his\s+|her\s+|unhe\s+)?(?:husband|wife|spouse|son|daughter|father|mother|brother|sister|friend|colleague|boss|manager)|"
    r"(?:his|her|unke|unka)\s+(?:loan|emi|overdue|pending|payment|debt)"
    r")\b"
)


def _is_before_verification(turn_idx: int, verified_turn: int | None, allow_same_turn: bool) -> bool:
    if verified_turn is None:
        return True
    if allow_same_turn:
        return turn_idx < verified_turn
    return turn_idx <= verified_turn


def evaluate(call: CallRecord, policy: PolicyConfig) -> list[Finding]:
    """Flag agent debt disclosures before identity verification or to a third party."""
    rule = policy.get_rule("R4")
    if not rule.enabled:
        return []

    allow_same = policy.thresholds.r4_allow_same_turn_disclosure
    verified_turn = call.identity_verified_at_turn
    third_party_seen = False
    findings: list[Finding] = []

    for idx, turn in enumerate(call.turns):
        if turn.speaker == Speaker.THIRD_PARTY:
            third_party_seen = True
            continue
        if turn.speaker != Speaker.AGENT:
            continue

        norm = normalize_text(turn.text, compact=False)
        if not _DEBT_DETAIL_RE.search(norm):
            continue

        addressed_third_party = bool(_THIRD_PARTY_ADDRESS_RE.search(norm))
        before_verif = _is_before_verification(idx, verified_turn, allow_same)
        unverified_with_third_party = third_party_seen and (
            verified_turn is None or idx <= verified_turn
        )

        if addressed_third_party or unverified_with_third_party or before_verif:
            reason = (
                "Debt details disclosed to third party"
                if (addressed_third_party or unverified_with_third_party)
                else "Debt details disclosed before identity verification"
            )
            findings.append(
                Finding(
                    rule_id="R4",
                    severity=rule.severity,
                    confidence=Confidence.CONFIRMED,
                    turn_index=idx,
                    evidence=f"[{reason}] {turn.text}",
                )
            )

    return findings
