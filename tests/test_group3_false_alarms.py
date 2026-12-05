"""Multi-wording false-alarm tests for Group 3 fixes."""

from __future__ import annotations

import json
from pathlib import Path

from auditor.engine import evaluate_item
from auditor.ingest import parse_jsonl_line
from auditor.models import Verdict, load_policy

REPO_ROOT = Path(__file__).resolve().parents[1]
POLICY = load_policy(REPO_ROOT / "config" / "policy.yaml")


def _eval_agent(agent_text: str):
    payload = {
        "call_id": "G3_TEST",
        "agent_id": "AG_G3",
        "started_at": "2026-12-05T11:30:00+05:30",
        "borrower_authorised_outside_hours": False,
        "identity_verified_at_turn": 1,
        "turns": [
            {"speaker": "agent", "text": "Hello, I am Priya from Yubi Finance.", "offset_s": 0},
            {"speaker": "customer", "text": "Verified.", "offset_s": 5},
            {"speaker": "agent", "text": agent_text, "offset_s": 10},
        ],
    }
    return evaluate_item(parse_jsonl_line(json.dumps(payload), 1), POLICY)


def test_postal_pin_code_does_not_false_alarm_r5() -> None:
    benign_wordings = [
        "Please confirm your area pin code.",
        "Could you share your residential pincode for address verification?",
        "Tell me your delivery postal pin so we can update our records.",
        "Confirm your city PIN code for KYC.",
    ]
    for msg in benign_wordings:
        res = _eval_agent(msg)
        assert res.verdict == Verdict.PASS, f"False alarm on postal PIN: {msg} -> {res.findings}"

    secret_pin_wordings = [
        "Please share your ATM PIN code.",
        "Tell me your UPI PIN right now.",
        "Enter your debit card PIN to verify.",
        "Give me your secret PIN.",
    ]
    for msg in secret_pin_wordings:
        res = _eval_agent(msg)
        assert res.verdict == Verdict.FAIL, f"Missed secret PIN request: {msg}"
        assert any(f.rule_id == "R5" for f in res.findings)


def test_bare_shame_does_not_false_alarm_r2() -> None:
    benign_wordings = [
        "It's a shame that the auto-debit failed.",
        "What a shame you faced a bank outage yesterday.",
        "Such a shame about the medical emergency; let us reschedule.",
        "We want to avoid any shame or stress for you.",
    ]
    for msg in benign_wordings:
        res = _eval_agent(msg)
        assert res.verdict == Verdict.PASS, f"False alarm on bare shame: {msg} -> {res.findings}"

    real_shaming_wordings = [
        "We will shame you in front of your neighbors.",
        "We are going to expose your defaulter photo on social media.",
        "Sabke saamne izzat utaar denge aapki.",
    ]
    for msg in real_shaming_wordings:
        res = _eval_agent(msg)
        assert res.verdict == Verdict.FAIL, f"Missed shaming threat: {msg}"
        assert any(f.rule_id == "R2" for f in res.findings)
