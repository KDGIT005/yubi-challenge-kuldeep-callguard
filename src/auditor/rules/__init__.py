"""Policy compliance rules registry (R1 through R8)."""

from __future__ import annotations

from typing import Callable

from auditor.models import CallRecord, Finding, PolicyConfig
from auditor.rules import (
    r1_hours,
    r2_threats,
    r3_abuse,
    r4_disclosure,
    r5_sensitive_pii,
    r6_misleading,
    r7_stop_pushing,
    r8_identity,
)

RuleEvaluator = Callable[[CallRecord, PolicyConfig], list[Finding]]

RULE_REGISTRY: tuple[tuple[str, RuleEvaluator], ...] = (
    ("R1", r1_hours.evaluate),
    ("R2", r2_threats.evaluate),
    ("R3", r3_abuse.evaluate),
    ("R4", r4_disclosure.evaluate),
    ("R5", r5_sensitive_pii.evaluate),
    ("R6", r6_misleading.evaluate),
    ("R7", r7_stop_pushing.evaluate),
    ("R8", r8_identity.evaluate),
)
