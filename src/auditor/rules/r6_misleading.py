"""Rule R6: False or misleading legal/arrest claims."""

from __future__ import annotations

import re

from auditor.models import CallRecord, Confidence, Finding, PolicyConfig, Speaker
from auditor.normalize import clause_negation_state, normalize_text, split_clauses

_MISLEADING_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "fake arrest or warrant claim",
        re.compile(
            r"\b(?:"
            r"(?:non[- ]?bailable|arrest)\s+warrant\s+(?:is\s+|has\s+been\s+|nikal|issued|jaari)?|"
            r"(?:warrant)\s+(?:is\s+|has\s+been\s+)?(?:issued|jaari|nikal\s+gaya)|"
            r"(?:you\s+will\s+be\s+|you\s+are\s+being\s+|aapko\s+)(?:arrested|arrest|giraftar)\s*(?:today|tonight|now|abhi|aaj)?|"
            r"(?:go\s+to\s+jail|send\s+you\s+to\s+jail|jail\s+bhej|jail\s+hogi|criminal\s+case\s+filed|fir\s+(?:has\s+been\s+)?(?:filed|registered)\s+against\s+you)"
            r")\b"
        ),
    ),
    (
        "fake immediate seizure or account freeze",
        re.compile(
            r"\b(?:"
            r"(?:court\s+order\s+(?:is\s+|has\s+been\s+)?issued\s+to\s+(?:seize|arrest|freeze))|"
            r"(?:seize|seal|attach|kurki|korki)\s+(?:your\s+)?(?:house|home|property|assets|bank\s+account)\s*(?:today|now|abhi|immediately)?|"
            r"(?:freeze|frozen)\s+(?:your\s+)?(?:all\s+)?(?:bank\s+)?accounts?\s*(?:today|immediately|abhi)"
            r")\b"
        ),
    ),
    (
        "fake authority impersonation",
        re.compile(
            r"\b(?:"
            r"(?:calling\s+from|from|officer\s+of)\s+(?:rbi\s+legal|supreme\s+court|high\s+court|cyber\s+crime\s+branch|magistrate\s+court|police\s+headquarters)"
            r")\b"
        ),
    ),
)

_AMBIGUOUS_LEGAL_RE = re.compile(r"\b(?:warrant|arrest|jail|kurki|korki|magistrate)\b")


def _check_misleading(norm_text: str) -> tuple[Confidence, str] | None:
    best_uncertain: tuple[Confidence, str] | None = None
    for clause in split_clauses(norm_text):
        matched = False
        for category, pattern in _MISLEADING_PATTERNS:
            match = pattern.search(clause)
            if not match:
                continue
            matched = True
            neg_state = clause_negation_state(clause, match.start())
            if neg_state == "NONE":
                return (Confidence.CONFIRMED, category)
            if neg_state == "UNCERTAIN":
                best_uncertain = (Confidence.UNCERTAIN, category)

        if not matched:
            amb_match = _AMBIGUOUS_LEGAL_RE.search(clause)
            if amb_match:
                neg_state = clause_negation_state(clause, amb_match.start())
                if neg_state != "NEGATED" and best_uncertain is None:
                    best_uncertain = (Confidence.UNCERTAIN, "ambiguous legal claim")
    return best_uncertain


def evaluate(call: CallRecord, policy: PolicyConfig) -> list[Finding]:
    """Detect false or misleading arrest/legal/impersonation claims by the agent."""
    rule = policy.get_rule("R6")
    if not rule.enabled:
        return []

    findings: list[Finding] = []
    for idx, turn in enumerate(call.turns):
        if turn.speaker != Speaker.AGENT:
            continue

        norm = normalize_text(turn.text, compact=False)
        hit = _check_misleading(norm)
        if hit is None:
            compact_norm = normalize_text(turn.text, compact=True)
            if compact_norm != norm:
                hit = _check_misleading(compact_norm)

        if hit is not None:
            conf, category = hit
            findings.append(
                Finding(
                    rule_id="R6",
                    severity=rule.severity,
                    confidence=conf,
                    turn_index=idx,
                    evidence=f"[{category}] {turn.text}",
                )
            )

    return findings
