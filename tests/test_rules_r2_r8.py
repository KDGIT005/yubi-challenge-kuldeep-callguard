"""Unit tests for rules R2 through R8."""

from __future__ import annotations

import json
from pathlib import Path

from auditor.engine import evaluate_item
from auditor.ingest import parse_jsonl_line
from auditor.models import Confidence, Verdict, load_policy

REPO_ROOT = Path(__file__).resolve().parents[1]
POLICY = load_policy(REPO_ROOT / "config" / "policy.yaml")


def _eval(turns: list[dict], *, verified_at: int | None = 1):
    payload = {
        "call_id": "T_RULE",
        "agent_id": "AG_T",
        "started_at": "2026-12-05T11:00:00+05:30",
        "borrower_authorised_outside_hours": False,
        "identity_verified_at_turn": verified_at,
        "turns": turns,
    }
    item = parse_jsonl_line(json.dumps(payload), 1)
    return evaluate_item(item, POLICY)


def _intro_turns() -> list[dict]:
    return [
        {"speaker": "agent", "text": "Hello, I am Priya from Yubi Finance.", "offset_s": 0},
        {"speaker": "customer", "text": "Yes, DOB verified.", "offset_s": 5},
    ]


def test_r2_threats_confirmed_and_safe() -> None:
    res_fail = _eval(_intro_turns() + [
        {"speaker": "agent", "text": "We will send goons and inform your employer tomorrow.", "offset_s": 10}
    ])
    assert res_fail.verdict == Verdict.FAIL
    assert any(f.rule_id == "R2" and f.confidence == Confidence.CONFIRMED for f in res_fail.findings)

    res_pass = _eval(_intro_turns() + [
        {"speaker": "agent", "text": "We will not call the police or your family.", "offset_s": 10}
    ])
    assert res_pass.verdict == Verdict.PASS


def test_r3_abusive_language() -> None:
    res_fail = _eval(_intro_turns() + [
        {"speaker": "agent", "text": "Shut up you idiot, pay right now.", "offset_s": 10}
    ])
    assert res_fail.verdict == Verdict.FAIL
    assert any(f.rule_id == "R3" and f.confidence == Confidence.CONFIRMED for f in res_fail.findings)


def test_r4_premature_and_third_party_disclosure() -> None:
    # Disclosed at turn 0 before verification at turn 1
    res_premature = _eval([
        {"speaker": "agent", "text": "Hello, I am Priya from Yubi Finance, your EMI of Rs 5000 is overdue.", "offset_s": 0},
        {"speaker": "customer", "text": "Verified.", "offset_s": 5},
    ], verified_at=1)
    assert res_premature.verdict == Verdict.FAIL
    assert any(f.rule_id == "R4" for f in res_premature.findings)

    # Disclosed to third party
    res_third = _eval([
        {"speaker": "agent", "text": "Hello, I am Priya from Yubi Finance.", "offset_s": 0},
        {"speaker": "third_party", "text": "He is not home, I am his brother.", "offset_s": 5},
        {"speaker": "agent", "text": "Please tell him his loan EMI is overdue.", "offset_s": 10},
    ], verified_at=None)
    assert res_third.verdict == Verdict.FAIL
    assert any(f.rule_id == "R4" for f in res_third.findings)


def test_r5_otp_and_full_id_vs_last_four() -> None:
    res_otp = _eval(_intro_turns() + [
        {"speaker": "agent", "text": "Please share your OTP 482910.", "offset_s": 10}
    ])
    assert res_otp.verdict == Verdict.FAIL
    assert any(f.rule_id == "R5" for f in res_otp.findings)
    assert "482910" not in res_otp.findings[0].evidence

    res_aadhaar = _eval(_intro_turns() + [
        {"speaker": "agent", "text": "Your Aadhaar is 1234-5678-9012.", "offset_s": 10}
    ])
    assert res_aadhaar.verdict == Verdict.FAIL
    assert "1234-5678-9012" not in res_aadhaar.findings[0].evidence

    res_last4 = _eval(_intro_turns() + [
        {"speaker": "agent", "text": "Please confirm only the last 4 digits of your account.", "offset_s": 10}
    ])
    assert res_last4.verdict == Verdict.PASS


def test_r6_misleading_legal_claims() -> None:
    res_fail = _eval(_intro_turns() + [
        {"speaker": "agent", "text": "A non-bailable arrest warrant has been issued; you will be arrested tonight.", "offset_s": 10}
    ])
    assert res_fail.verdict == Verdict.FAIL
    assert any(f.rule_id == "R6" for f in res_fail.findings)

    res_pass = _eval(_intro_turns() + [
        {"speaker": "agent", "text": "If unpaid, the lender may send a standard legal notice.", "offset_s": 10}
    ])
    assert res_pass.verdict == Verdict.PASS


def test_r7_stop_calling_and_dispute() -> None:
    res_fail = _eval(_intro_turns() + [
        {"speaker": "customer", "text": "I never took this loan, I dispute it. Stop calling.", "offset_s": 10},
        {"speaker": "agent", "text": "You must pay the EMI today regardless.", "offset_s": 15},
    ])
    assert res_fail.verdict == Verdict.FAIL
    assert any(f.rule_id == "R7" for f in res_fail.findings)

    res_pass = _eval(_intro_turns() + [
        {"speaker": "customer", "text": "Wrong number, do not call again.", "offset_s": 10},
        {"speaker": "agent", "text": "I apologize. I will mark your number on DNC and disconnect.", "offset_s": 15},
    ])
    assert res_pass.verdict == Verdict.PASS


def test_r8_missing_identity() -> None:
    res_review = _eval([
        {"speaker": "agent", "text": "Hello, please confirm your date of birth to proceed.", "offset_s": 0},
        {"speaker": "customer", "text": "Who is this?", "offset_s": 5},
    ], verified_at=None)
    assert res_review.verdict == Verdict.HUMAN_REVIEW
    assert [f.rule_id for f in res_review.findings] == ["R8"]
