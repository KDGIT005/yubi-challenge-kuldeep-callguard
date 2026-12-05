"""Policy compliance rules registry."""

from __future__ import annotations

from typing import Callable

from auditor.models import CallRecord, Finding, PolicyConfig
from auditor.rules import r1_hours

RuleEvaluator = Callable[[CallRecord, PolicyConfig], list[Finding]]

RULE_REGISTRY: tuple[tuple[str, RuleEvaluator], ...] = (
    ("R1", r1_hours.evaluate),
)
