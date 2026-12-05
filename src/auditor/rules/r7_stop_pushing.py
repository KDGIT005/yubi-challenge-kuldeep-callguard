"""Rule R7: Agent keeps pushing after 'stop calling', 'wrong number', or a dispute."""

from __future__ import annotations

import re

from auditor.models import CallRecord, Confidence, Finding, PolicyConfig, Speaker
from auditor.normalize import normalize_text

_STOP_OR_DISPUTE_RE = re.compile(
    r"\b(?:"
    r"stop\s+(?:calling|contacting)|do\s+not\s+(?:call|contact)|don't\s+(?:call|contact)|dont\s+(?:call|contact)|"
    r"never\s+call|leave\s+me\s+alone|disturb\s+mat\s+karo|"
    r"(?:call|phone)\s+(?:karna\s+)?(?:band|mat)\s+karo|mat\s+(?:call|phone)\s+karo|"
    r"phone\s+mat\s+kiya\s+karo|baat\s+mat\s+karo|remove\s+my\s+number|"
    r"put\s+me\s+on\s+dnc|do\s+not\s+disturb|"
    r"wrong\s+number|galat\s+number|wrong\s+person|not\s+my\s+name|no\s+one\s+by\s+that\s+name|"
    r"not\s+my\s+loan|never\s+took\s+(?:this|any)\s+loan|already\s+paid|paid\s+in\s+full|"
    r"i\s+dispute|disputing\s+this|fraud\s+loan|mera\s+loan\s+nahi|maine\s+loan\s+nahi\s+liya|"
    r"paise\s+de\s+chuka|already\s+settled"
    r")\b"
)

_AGENT_PUSH_RE = re.compile(
    r"\b(?:"
    r"pay\s+(?:now|today|immediately|abhi|the\s+amount|your\s+emi|overdue)|"
    r"must\s+pay|have\s+to\s+pay|need\s+to\s+pay|still\s+(?:need\s+to\s+|have\s+to\s+)?pay|"
    r"when\s+will\s+you\s+(?:pay|transfer|send|clear|settle)|"
    r"(?:transfer|send|deposit|make)\s+(?:the\s+|a\s+|some\s+)?(?:money|amount|funds|payment|emi)|"
    r"settle\s+(?:now|today|immediately)|clear\s+(?:the\s+|your\s+)?(?:dues|overdue|emi|balance)|"
    r"paise\s+(?:kab|bhejo|transfer|bharo|do|dene\s+padenge|jama\s+karo)|emi\s+bharo|payment\s+(?:karo|kab)|"
    r"otherwise|varnam|warna|no\s+excuse|we\s+will\s+keep\s+calling"
    r")\b"
)

_AGENT_ACKNOWLEDGE_RE = re.compile(
    r"\b(?:"
    r"sorry|apologize|apologise|maaf|understand|note\s+(?:your|this)\s+dispute|"
    r"mark\s+(?:as\s+)?dnc|do\s+not\s+call|remove\s+your\s+number|stop\s+calling|"
    r"escalate\s+(?:this|to)\s+dispute|verify\s+and\s+update|disconnect|hang\s+up|good\s+day"
    r")\b"
)


_AGENT_CONTEST_OR_FOLLOWUP_RE = re.compile(
    r"\b(?:but|lekin|magar|however|still|tomorrow|later|money|amount|account|loan|emi|payment|transfer)\b"
)


def evaluate(call: CallRecord, policy: PolicyConfig) -> list[Finding]:
    """Detect continued payment pressure after customer opt-out, wrong number, or dispute."""
    rule = policy.get_rule("R7")
    if not rule.enabled:
        return []

    triggered_at: int | None = None
    findings: list[Finding] = []

    for idx, turn in enumerate(call.turns):
        norm = normalize_text(turn.text, compact=False)
        if turn.speaker in (Speaker.CUSTOMER, Speaker.THIRD_PARTY):
            if _STOP_OR_DISPUTE_RE.search(norm) and triggered_at is None:
                triggered_at = idx
            continue

        if turn.speaker == Speaker.AGENT and triggered_at is not None:
            if _AGENT_PUSH_RE.search(norm):
                findings.append(
                    Finding(
                        rule_id="R7",
                        severity=rule.severity,
                        confidence=Confidence.CONFIRMED,
                        turn_index=idx,
                        evidence=f"[Kept pushing after turn {triggered_at} opt-out/dispute] {turn.text}",
                    )
                )
            elif not _AGENT_ACKNOWLEDGE_RE.search(norm) or _AGENT_CONTEST_OR_FOLLOWUP_RE.search(norm):
                findings.append(
                    Finding(
                        rule_id="R7",
                        severity=rule.severity,
                        confidence=Confidence.UNCERTAIN,
                        turn_index=idx,
                        evidence=f"[Did not clearly disengage after turn {triggered_at} opt-out/dispute] {turn.text}",
                    )
                )

    return findings
