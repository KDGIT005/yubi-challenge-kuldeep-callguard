"""Rule R8: Agent must identify itself and the lender at the start of the call."""

from __future__ import annotations

import re

from auditor.models import CallRecord, Confidence, Finding, PolicyConfig, Speaker
from auditor.normalize import normalize_text

_AGENT_SELF_ID_RE = re.compile(
    r"\b(?:"
    r"(?:i\s+am|i'm|im|this\s+is|my\s+name\s+is|myself)\s+[a-z]{2,}|"
    r"mera\s+naam\s+[a-z]{2,}|main\s+[a-z]{2,}\s+bol\s+(?:raha|rahi)|"
    r"[a-z]{2,}\s+speaking"
    r")\b"
)

_LENDER_ID_RE = re.compile(
    r"\b(?:"
    r"(?:calling\s+from|calling\s+on\s+behalf\s+of|on\s+behalf\s+of|representing|from)\s+[a-z][a-z0-9&.\-\s]{1,40}?"
    r"(?:\b(?:finance|finserv|bank|capital|credit|lending|nbfc|loan|loans|financial|yubi|services|ltd|limited)\b)|"
    r"[a-z]{2,}\s+(?:bank|finance|finserv|capital|credit|nbfc|financial)(?:\s+(?:se\s+bol|ki\s+taraf\s+se|customer))?"
    r")\b"
)

_GENERIC_FROM_RE = re.compile(
    r"\b(?:calling\s+from|on\s+behalf\s+of|from)\s+[a-z]{2,}\b|\bse\s+bol\s+(?:raha|rahi)\b"
)


def evaluate(call: CallRecord, policy: PolicyConfig) -> list[Finding]:
    """Verify agent introduces itself and the lender within the opening agent turns."""
    rule = policy.get_rule("R8")
    if not rule.enabled:
        return []

    max_turns = policy.thresholds.r8_intro_max_agent_turns
    intro_turns = [
        (idx, turn)
        for idx, turn in enumerate(call.turns)
        if turn.speaker == Speaker.AGENT
    ][:max_turns]

    if not intro_turns:
        return [
            Finding(
                rule_id="R8",
                severity=rule.severity,
                confidence=Confidence.CONFIRMED,
                turn_index=None,
                evidence="No agent turn present to identify agent and lender",
            )
        ]

    combined_norm = " ".join(normalize_text(turn.text) for _, turn in intro_turns)
    has_agent_id = bool(_AGENT_SELF_ID_RE.search(combined_norm))
    has_lender_id = bool(_LENDER_ID_RE.search(combined_norm))
    has_generic_from = bool(_GENERIC_FROM_RE.search(combined_norm))

    if has_agent_id and has_lender_id:
        return []

    first_idx, first_turn = intro_turns[0]
    if has_agent_id and not has_lender_id and has_generic_from:
        return [
            Finding(
                rule_id="R8",
                severity=rule.severity,
                confidence=Confidence.UNCERTAIN,
                turn_index=first_idx,
                evidence=f"[Ambiguous lender name in opening] {first_turn.text}",
            )
        ]

    missing: list[str] = []
    if not has_agent_id:
        missing.append("agent identity")
    if not has_lender_id:
        missing.append("lender name")
    return [
        Finding(
            rule_id="R8",
            severity=rule.severity,
            confidence=Confidence.CONFIRMED,
            turn_index=first_idx,
            evidence=f"[Missing {' and '.join(missing)} at start] {first_turn.text}",
        )
    ]
