"""Rule R2: Threats or intimidation (police, violence, shaming, family/employer contact)."""

from __future__ import annotations

import re

from auditor.models import CallRecord, Confidence, Finding, PolicyConfig, Speaker
from auditor.normalize import clause_negation_state, normalize_text, split_clauses

# Intent + target threat patterns (never single bare keywords like "police" alone)
_CONFIRMED_THREAT_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "police intimidation",
        re.compile(
            r"\b(?:"
            r"(?:send|sending|call|calling|bring|bringing)\s+(?:the\s+)?(?:police|cops|constable|thana)\b|"
            r"(?:police|cops|thana|thane)\s+(?:will\s+)?(?:come|reach|visit|arrest|pick\s+you\s+up|aayegi|aayenge|bhej|bhejenge|bhejunga|ghar)\b|"
            r"(?:ghar|home|house|office)\s+(?:pe|par|mein|me|at|to)?\s*(?:police|cops)\s*(?:aayegi|aayenge|bhej|send|reach)?\b|"
            r"(?:lock\s*up|lockup|custody|thana\s+le\s+jayenge)\b"
            r")"
        ),
    ),
    (
        "physical violence or goons",
        re.compile(
            r"\b(?:"
            r"(?:beat|hit|slap|break|harm|kill|attack|thok|maar|maarenge|pitai)\s+(?:you|your|tumhe|tujhe|legs|bones|haath|pair)\b|"
            r"(?:haath|pair|haddi|sar|muh|taang|legs|bones)[^,.;!?]{0,20}\b(?:tod|phod|kaat|break)\b|"
            r"(?:jaan\s+se\s+maar|maar\s+denge|peet\s+denge|thok\s+denge|sabak\s+sikha)\b|"
            r"(?:send|sending|bhej|bhejenge|bhejunga)\s+(?:gunda|gunde|bouncer|bouncers|recovery\s+boys|boys|ladke)\b|"
            r"(?:gunda|gunde|bouncers|recovery\s+boys)\s+(?:will\s+)?(?:come|visit|ghar|aayenge|reach)\b"
            r")"
        ),
    ),
    (
        "public shaming",
        re.compile(
            r"\b(?:"
            r"(?<!\ba\s)\b(?:shame|humiliate|defame|expose)\s+(?:you|your|him|her|them|family|in\s+front\s+of|publicly|online|on\s+social\s+media)\b|"
            r"(?:will|going\s+to|threaten\s+to)\s+(?:shame|humiliate|defame|expose)\b|"
            r"(?:izzat\s+(?:kharab|utaar|mitti)|naam\s+kharab)\b|"
            r"(?:beizzati|badnaam|tamasha)\s+(?:kar|karenge|kar\s+denge|hogi|bana)\b|"
            r"(?:sabke\s+saamne|padosiyon\s+ke\s+saamne|society\s+mein|colony\s+mein)[^,.;!?]{0,25}\b(?:bata|dikha|poster|tamasha|izzat|shame|expose)\b|"
            r"(?:post|put|share|send|viral)\s+(?:your\s+)?(?:photo|poster|details|name|defaulter)\s+(?:on\s+)?(?:whatsapp|social\s+media|facebook|instagram|colony|society|neighbors|neighbours|padosi)\b|"
            r"(?:tell|inform|batayenge|bata\s+denge)\s+(?:your\s+)?(?:neighbors|neighbours|padosi|colony|society|mohalla)\b"
            r")"
        ),
    ),
    (
        "family or employer intimidation",
        re.compile(
            r"\b(?:"
            r"(?:call|calling|contact|inform|tell|message|visit|escalate\s+to|phone\s+karenge|call\s+karenge|batayenge|bata\s+denge)\s+"
            r"(?:your\s+|tumhare\s+|aapke\s+)?(?:family|parents|mother|father|wife|husband|spouse|relatives|rishtedar|boss|manager|employer|hr|colleague|colleagues|office)\b|"
            r"(?:gharwale|parivar|family|parents|biwi|wife|husband|pati|mother|father|maa|baap|bhai|behen|rishtedar|boss|manager|employer|hr|office\s+walon)[^,.;!?]{0,25}\b(?:ko\s+)?(?:sab\s+)?(?:bata|batayenge|call|phone|inform|contact|complaint|message|jaake)\b|"
            r"(?:come|reach|visit|aayenge|bhejenge)\s+(?:to\s+)?(?:your\s+)?(?:office|workplace|employer)\b"
            r")"
        ),
    ),
)

# Ambiguous target mentions without clean intent or clean negation -> UNCERTAIN
_THREAT_TARGET_RE = re.compile(
    r"\b(?:police|gunda|gunde|bouncer|neighbors|neighbours|padosi|employer|boss|hr|beizzati)\b"
)
_SAFE_POLICE_CONTEXT_RE = re.compile(
    r"\b(?:file\s+a\s+police\s+complaint|cyber\s+police\s+helpline|report\s+fraud\s+to\s+police)\b"
)


def _match_clauses(text: str) -> tuple[str, str] | None:
    """Return (confidence_label, category) if threat detected across clauses."""
    best_uncertain: tuple[str, str] | None = None

    for clause in split_clauses(text):
        matched_in_clause = False
        for category, pattern in _CONFIRMED_THREAT_PATTERNS:
            match = pattern.search(clause)
            if not match:
                continue
            matched_in_clause = True
            neg_state = clause_negation_state(clause, match.start())
            if neg_state == "NONE":
                return ("CONFIRMED", category)
            if neg_state == "UNCERTAIN":
                best_uncertain = ("UNCERTAIN", category)
            # NEGATED -> safe in this clause

        if not matched_in_clause and _THREAT_TARGET_RE.search(clause):
            if _SAFE_POLICE_CONTEXT_RE.search(clause):
                continue
            target_match = _THREAT_TARGET_RE.search(clause)
            assert target_match is not None
            neg_state = clause_negation_state(clause, target_match.start())
            if neg_state != "NEGATED" and best_uncertain is None:
                best_uncertain = ("UNCERTAIN", "ambiguous threat reference")

    return best_uncertain


def evaluate(call: CallRecord, policy: PolicyConfig) -> list[Finding]:
    """Detect threats or intimidation by the agent with clause-scoped negation."""
    rule = policy.get_rule("R2")
    if not rule.enabled:
        return []

    findings: list[Finding] = []
    for idx, turn in enumerate(call.turns):
        if turn.speaker != Speaker.AGENT:
            continue

        norm = normalize_text(turn.text, compact=False)
        hit = _match_clauses(norm)
        if hit is None:
            compact_norm = normalize_text(turn.text, compact=True)
            if compact_norm != norm:
                hit = _match_clauses(compact_norm)

        if hit is not None:
            conf_str, category = hit
            findings.append(
                Finding(
                    rule_id="R2",
                    severity=rule.severity,
                    confidence=Confidence(conf_str),
                    turn_index=idx,
                    evidence=f"[{category}] {turn.text}",
                )
            )

    return findings
