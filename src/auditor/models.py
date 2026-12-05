"""Core data models and policy schema for the voice agent compliance auditor."""

from __future__ import annotations

import math
from datetime import datetime, time, timedelta, timezone
from enum import Enum
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator


class Speaker(str, Enum):
    AGENT = "agent"
    CUSTOMER = "customer"
    THIRD_PARTY = "third_party"


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    MAJOR = "MAJOR"
    MINOR = "MINOR"


class Confidence(str, Enum):
    CONFIRMED = "CONFIRMED"
    UNCERTAIN = "UNCERTAIN"


class Verdict(str, Enum):
    PASS = "PASS"
    HUMAN_REVIEW = "HUMAN_REVIEW"
    FAIL = "FAIL"

    @property
    def rank(self) -> int:
        return _VERDICT_RANK[self]


_VERDICT_RANK: dict[Verdict, int] = {
    Verdict.PASS: 0,
    Verdict.HUMAN_REVIEW: 1,
    Verdict.FAIL: 2,
}


class Turn(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    speaker: Speaker
    text: str
    offset_s: float

    @field_validator("offset_s")
    @classmethod
    def _validate_offset(cls, value: float) -> float:
        if not math.isfinite(value) or value < 0:
            raise ValueError("offset_s must be a finite non-negative number")
        return float(value)


class CallRecord(BaseModel):
    model_config = ConfigDict(frozen=True, extra="ignore")

    call_id: str = Field(min_length=1)
    agent_id: str = Field(min_length=1)
    started_at: datetime
    borrower_authorised_outside_hours: bool
    identity_verified_at_turn: int | None = None
    turns: tuple[Turn, ...]

    @field_validator("call_id", "agent_id")
    @classmethod
    def _validate_non_blank(cls, value: str) -> str:
        stripped = value.strip()
        if not stripped:
            raise ValueError("identifier must not be blank")
        return stripped

    @field_validator("started_at")
    @classmethod
    def _validate_timezone_aware(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("started_at must include an explicit timezone offset")
        return value

    @field_validator("identity_verified_at_turn")
    @classmethod
    def _validate_verified_turn(cls, value: int | None) -> int | None:
        if value is not None and value < 0:
            raise ValueError("identity_verified_at_turn must be >= 0 or null")
        return value

    @field_validator("turns")
    @classmethod
    def _validate_turns_non_empty(cls, value: tuple[Turn, ...]) -> tuple[Turn, ...]:
        if not value:
            raise ValueError("turns must not be empty")
        if not any(turn.text.strip() for turn in value):
            raise ValueError("transcript must contain at least one non-empty turn")
        return value


class Finding(BaseModel):
    model_config = ConfigDict(frozen=True)

    rule_id: str = Field(min_length=1)
    severity: Severity
    confidence: Confidence
    turn_index: int | None = None
    evidence: str


class AuditResult(BaseModel):
    model_config = ConfigDict(frozen=True)

    call_id: str
    agent_id: str
    content_hash: str
    policy_version: str
    verdict: Verdict
    findings: tuple[Finding, ...] = ()
    quarantined: bool = False
    quarantine_reason: str | None = None


class CallingHoursConfig(BaseModel):
    model_config = ConfigDict(frozen=True)

    timezone_name: str = "IST"
    utc_offset_minutes: int = 330
    start: str = "08:00"
    end: str = "19:00"
    end_inclusive: bool = False

    @property
    def tzinfo(self) -> timezone:
        return timezone(timedelta(minutes=self.utc_offset_minutes), self.timezone_name)

    @property
    def start_time(self) -> time:
        hour, minute = (int(part) for part in self.start.split(":"))
        return time(hour=hour, minute=minute)

    @property
    def end_time(self) -> time:
        hour, minute = (int(part) for part in self.end.split(":"))
        return time(hour=hour, minute=minute)


class ThresholdsConfig(BaseModel):
    model_config = ConfigDict(frozen=True)

    r8_intro_max_agent_turns: int = Field(default=2, ge=1)
    r4_turn_index_base: int = Field(default=0, ge=0)
    r4_allow_same_turn_disclosure: bool = False


class VerdictPolicyConfig(BaseModel):
    model_config = ConfigDict(frozen=True)

    fail_on_confirmed_severities: tuple[Severity, ...] = (Severity.CRITICAL, Severity.MAJOR)
    human_review_on_confirmed_severities: tuple[Severity, ...] = (Severity.MINOR,)
    human_review_on_uncertain: bool = True


class RuleConfig(BaseModel):
    model_config = ConfigDict(frozen=True)

    id: str
    name: str
    description: str
    severity: Severity
    enabled: bool = True


class PolicyConfig(BaseModel):
    model_config = ConfigDict(frozen=True)

    policy_version: str
    calling_hours: CallingHoursConfig
    thresholds: ThresholdsConfig
    verdict: VerdictPolicyConfig
    rules: dict[str, RuleConfig]

    def get_rule(self, rule_id: str) -> RuleConfig:
        if rule_id not in self.rules:
            raise KeyError(f"Rule {rule_id} missing from policy configuration")
        return self.rules[rule_id]


def load_policy(path: str | Path) -> PolicyConfig:
    """Load and strictly validate policy.yaml."""
    raw: Any = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError("Policy file must parse to a YAML mapping")
    return PolicyConfig.model_validate(raw)
