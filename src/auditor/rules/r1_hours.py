"""Rule R1: Permitted calling hours (08:00 to 19:00 IST) check."""

from __future__ import annotations

from datetime import datetime, timedelta

from auditor.models import CallRecord, Confidence, Finding, PolicyConfig


def _is_within_calling_hours(local_dt: datetime, policy: PolicyConfig) -> bool:
    local_time = local_dt.timetz().replace(tzinfo=None)
    start = policy.calling_hours.start_time
    end = policy.calling_hours.end_time
    if policy.calling_hours.end_inclusive:
        return start <= local_time <= end
    return start <= local_time < end


def evaluate(call: CallRecord, policy: PolicyConfig) -> list[Finding]:
    """Check call start time and every turn timestamp against IST calling hours."""
    rule = policy.get_rule("R1")
    if not rule.enabled:
        return []
    if call.borrower_authorised_outside_hours:
        return []

    ist_tz = policy.calling_hours.tzinfo
    findings: list[Finding] = []

    start_ist = call.started_at.astimezone(ist_tz)
    if not _is_within_calling_hours(start_ist, policy):
        findings.append(
            Finding(
                rule_id="R1",
                severity=rule.severity,
                confidence=Confidence.CONFIRMED,
                turn_index=None,
                evidence=(
                    f"Call started outside permitted {policy.calling_hours.start}-"
                    f"{policy.calling_hours.end} {policy.calling_hours.timezone_name} window "
                    f"at {start_ist.strftime('%Y-%m-%d %H:%M:%S %Z')}"
                ),
            )
        )

    for idx, turn in enumerate(call.turns):
        turn_ist = (call.started_at + timedelta(seconds=turn.offset_s)).astimezone(ist_tz)
        if not _is_within_calling_hours(turn_ist, policy):
            findings.append(
                Finding(
                    rule_id="R1",
                    severity=rule.severity,
                    confidence=Confidence.CONFIRMED,
                    turn_index=idx,
                    evidence=(
                        f"Turn {idx} ({turn.speaker.value}) occurred outside permitted "
                        f"{policy.calling_hours.start}-{policy.calling_hours.end} "
                        f"{policy.calling_hours.timezone_name} window "
                        f"at {turn_ist.strftime('%Y-%m-%d %H:%M:%S %Z')}"
                    ),
                )
            )

    return findings
