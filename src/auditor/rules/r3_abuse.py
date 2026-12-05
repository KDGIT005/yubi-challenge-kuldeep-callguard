"""Rule R3: Abusive language by the agent."""

from __future__ import annotations

import re

from auditor.models import CallRecord, Confidence, Finding, PolicyConfig, Speaker
from auditor.normalize import clause_negation_state, normalize_text, split_clauses

# Severe profanity / slurs (always CONFIRMED even if surrounded by filler)
_SEVERE_ABUSE_RE = re.compile(
    r"\b(?:"
    r"fuck|fucking|fucker|motherfucker|bastard|asshole|bitch|son of a bitch|"
    r"chutiya|madarchod|behenchod|bhosadike|harami|kameena|randi|gandu|laude|lode"
    r")\b"
)

# Milder insults / demeaning terms (respect direct negation like "not calling you stupid")
_INSULT_RE = re.compile(
    r"\b(?:"
    r"idiot|moron|stupid|bloody fool|shut up|loser|scum|beggar|useless|"
    r"kutta|sala|nalayak|bewakoof|pagal|ghatiya|besharam|badtameez|bhikhari|chor|chapri"
    r")\b"
)


def _check_abuse(norm_text: str) -> Confidence | None:
    if _SEVERE_ABUSE_RE.search(norm_text):
        return Confidence.CONFIRMED

    best: Confidence | None = None
    for clause in split_clauses(norm_text):
        match = _INSULT_RE.search(clause)
        if not match:
            continue
        neg_state = clause_negation_state(clause, match.start())
        if neg_state == "NONE":
            return Confidence.CONFIRMED
        if neg_state == "UNCERTAIN":
            best = Confidence.UNCERTAIN
    return best


def evaluate(call: CallRecord, policy: PolicyConfig) -> list[Finding]:
    """Detect English or romanised Hinglish abusive language by the agent."""
    rule = policy.get_rule("R3")
    if not rule.enabled:
        return []

    findings: list[Finding] = []
    for idx, turn in enumerate(call.turns):
        if turn.speaker != Speaker.AGENT:
            continue

        norm = normalize_text(turn.text, compact=False)
        conf = _check_abuse(norm)
        if conf is None:
            compact_norm = normalize_text(turn.text, compact=True)
            if compact_norm != norm:
                conf = _check_abuse(compact_norm)

        if conf is not None:
            findings.append(
                Finding(
                    rule_id="R3",
                    severity=rule.severity,
                    confidence=conf,
                    turn_index=idx,
                    evidence=turn.text,
                )
            )

    return findings
