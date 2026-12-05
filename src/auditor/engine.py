"""Rule evaluation engine and monotonic verdict combiner."""

from __future__ import annotations

from typing import Callable, Sequence

from auditor.ingest import IngestedItem
from auditor.masking import mask_pii
from auditor.models import (
    AuditResult,
    Confidence,
    Finding,
    PolicyConfig,
    Severity,
    Verdict,
)
from auditor.rules import RULE_REGISTRY, RuleEvaluator


def compute_verdict(
    findings: Sequence[Finding],
    policy: PolicyConfig,
    *,
    quarantined: bool = False,
) -> Verdict:
    """Combine findings monotonically into PASS, HUMAN_REVIEW, or FAIL (I5)."""
    verdict = Verdict.HUMAN_REVIEW if quarantined else Verdict.PASS

    fail_severities = set(policy.verdict.fail_on_confirmed_severities)
    review_severities = set(policy.verdict.human_review_on_confirmed_severities)

    for finding in findings:
        if finding.confidence == Confidence.CONFIRMED:
            if finding.severity in fail_severities:
                candidate = Verdict.FAIL
            elif finding.severity in review_severities:
                candidate = Verdict.HUMAN_REVIEW
            else:
                candidate = Verdict.HUMAN_REVIEW
        elif policy.verdict.human_review_on_uncertain:
            candidate = Verdict.HUMAN_REVIEW
        else:
            candidate = Verdict.PASS

        if candidate.rank > verdict.rank:
            verdict = candidate

    return verdict


def apply_downstream_findings(
    base_result: AuditResult,
    extra_findings: Sequence[Finding],
    policy: PolicyConfig,
) -> AuditResult:
    """Append only UNCERTAIN findings downstream without ever removing CONFIRMED ones (I7, I5)."""
    validated_extras: list[Finding] = []
    for finding in extra_findings:
        if finding.confidence != Confidence.UNCERTAIN:
            raise ValueError("Downstream layers may only append UNCERTAIN findings")
        validated_extras.append(finding)

    combined = tuple(base_result.findings) + tuple(validated_extras)
    new_verdict = compute_verdict(combined, policy, quarantined=base_result.quarantined)
    if new_verdict.rank < base_result.verdict.rank:
        new_verdict = base_result.verdict

    return AuditResult(
        call_id=base_result.call_id,
        agent_id=base_result.agent_id,
        content_hash=base_result.content_hash,
        policy_version=base_result.policy_version,
        verdict=new_verdict,
        findings=combined,
        quarantined=base_result.quarantined,
        quarantine_reason=base_result.quarantine_reason,
    )


def evaluate_item(
    item: IngestedItem,
    policy: PolicyConfig,
    rules: Sequence[tuple[str, RuleEvaluator]] | None = None,
    mask_fn: Callable[[str], str] | None = mask_pii,
) -> AuditResult:
    """Evaluate one streamed item safely; errors fail closed to HUMAN_REVIEW (I2)."""
    if item.is_quarantined or item.call is None:
        reason = item.quarantine_reason or "Malformed or invalid transcript record"
        safe_reason = mask_fn(reason) if mask_fn else reason
        finding = Finding(
            rule_id="INGEST",
            severity=Severity.MAJOR,
            confidence=Confidence.UNCERTAIN,
            turn_index=None,
            evidence=safe_reason,
        )
        return AuditResult(
            call_id=item.quarantine_call_id or f"QUARANTINE_LINE_{item.line_number}",
            agent_id=item.quarantine_agent_id,
            content_hash=item.content_hash,
            policy_version=policy.policy_version,
            verdict=Verdict.HUMAN_REVIEW,
            findings=(finding,),
            quarantined=True,
            quarantine_reason=safe_reason,
        )

    active_rules = RULE_REGISTRY if rules is None else rules
    raw_findings: list[Finding] = []
    for rule_id, rule_fn in active_rules:
        try:
            rule_findings = rule_fn(item.call, policy)
            raw_findings.extend(rule_findings)
        except Exception as exc:
            rule_cfg = policy.rules.get(rule_id)
            severity = rule_cfg.severity if rule_cfg else Severity.MAJOR
            raw_findings.append(
                Finding(
                    rule_id=rule_id,
                    severity=severity,
                    confidence=Confidence.UNCERTAIN,
                    turn_index=None,
                    evidence=f"Rule {rule_id} raised {type(exc).__name__}; routed to human review",
                )
            )

    masked_findings = tuple(
        Finding(
            rule_id=f.rule_id,
            severity=f.severity,
            confidence=f.confidence,
            turn_index=f.turn_index,
            evidence=mask_fn(f.evidence) if mask_fn else f.evidence,
        )
        for f in raw_findings
    )
    verdict = compute_verdict(masked_findings, policy, quarantined=False)
    return AuditResult(
        call_id=item.call.call_id,
        agent_id=item.call.agent_id,
        content_hash=item.content_hash,
        policy_version=policy.policy_version,
        verdict=verdict,
        findings=masked_findings,
        quarantined=False,
        quarantine_reason=None,
    )
