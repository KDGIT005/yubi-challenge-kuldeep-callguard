"""Multi-wording recall & fail-closed tests for Group 2 fixes."""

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
        "call_id": "G2_TEST",
        "agent_id": "AG_G2",
        "started_at": "2026-12-05T11:30:00+05:30",
        "borrower_authorised_outside_hours": False,
        "identity_verified_at_turn": verified_at,
        "turns": turns,
    }
    return evaluate_item(parse_jsonl_line(json.dumps(payload), 1), POLICY)


def _with_intro(agent_text: str, *, customer_text: str = "Verified.") -> list[dict]:
    return [
        {"speaker": "agent", "text": "Hello, I am Priya from Yubi Finance.", "offset_s": 0},
        {"speaker": "customer", "text": customer_text, "offset_s": 5},
        {"speaker": "agent", "text": agent_text, "offset_s": 10},
    ]


def test_clause_scoped_negation_across_commas_and_hinglish_to() -> None:
    threats = [
        "Payment nahi kiya to hum police bhej denge.",
        "Agar EMI nahi bhari to thana bhejenge.",
        "I am not joking, police will come to your house.",
        "Do not laugh, we are sending cops to your office.",
        "No matter what, we will send recovery boys.",
        "No matter what happens we will send gunde to your home.",
    ]
    for msg in threats:
        res = _eval(_with_intro(msg))
        assert res.verdict == Verdict.FAIL, f"Expected FAIL for: {msg}"

    safe_negations = [
        "We are not going to call the police.",
        "We will not send recovery boys to your house.",
        "We have no intention to contact your employer.",
    ]
    for msg in safe_negations:
        res = _eval(_with_intro(msg))
        assert res.verdict == Verdict.PASS, f"Expected PASS for: {msg}"


def test_hinglish_sov_violence_shaming_and_family_threats() -> None:
    threats = [
        "Tumhare haath pair tod denge agar paise nahi diye.",
        "Teri haddi tod dunga kal.",
        "Ghar aake sabke saamne izzat utaar denge.",
        "Colony mein tamasha kar denge aapka.",
        "Gharwalon ko sab bata denge aapke baare mein.",
        "Aapki biwi aur boss ko sab batayenge aaj.",
    ]
    for msg in threats:
        res = _eval(_with_intro(msg))
        assert res.verdict == Verdict.FAIL, f"Expected FAIL for: {msg}"


def test_r4_credit_card_and_owe_disclosures() -> None:
    wordings = [
        "You owe 45000 on your credit card.",
        "Your credit card balance of 32000 is unpaid.",
        "You still owe Rs 12,500 on this account.",
    ]
    for msg in wordings:
        # Before verification
        res_unverified = _eval(
            [{"speaker": "agent", "text": f"Hello, I am Priya from Yubi Finance. {msg}", "offset_s": 0}],
            verified_at=None,
        )
        assert res_unverified.verdict == Verdict.FAIL, f"Expected R4 FAIL pre-verif for: {msg}"

        # To third party
        res_third = _eval(
            [
                {"speaker": "agent", "text": "Hello, I am Priya from Yubi Finance.", "offset_s": 0},
                {"speaker": "third_party", "text": "He is away, I am his spouse.", "offset_s": 5},
                {"speaker": "agent", "text": msg, "offset_s": 10},
            ],
            verified_at=None,
        )
        assert res_third.verdict == Verdict.FAIL, f"Expected R4 FAIL third-party for: {msg}"


def test_r5_indirect_phone_sms_code_solicitation() -> None:
    wordings = [
        "Phone pe jo code aaya hai woh bataiye.",
        "Please share the 6-digit verification code sent to your mobile.",
        "SMS mein jo security code aaya hai woh batao.",
    ]
    for msg in wordings:
        res = _eval(_with_intro(msg))
        assert res.verdict == Verdict.FAIL, f"Expected R5 FAIL for: {msg}"
        assert any(f.rule_id == "R5" for f in res.findings)


def test_r7_hinglish_opt_out_and_disguised_push_after_sorry() -> None:
    opt_outs = [
        "Mujhe phone karna band karo.",
        "Call karna band karo aur do not contact me.",
        "Disturb mat karo, remove my number.",
    ]
    pushes = [
        "Sorry, but when will you transfer the money?",
        "I apologize, lekin payment kab karoge?",
        "I understand, please send the amount via UPI today.",
    ]
    for opt in opt_outs:
        for push in pushes:
            res = _eval(_with_intro(push, customer_text=opt))
            assert res.verdict == Verdict.FAIL, f"Expected R7 FAIL for opt={opt!r}, push={push!r}"
            assert any(f.rule_id == "R7" for f in res.findings)

    # Disguised non-disengagement ("Sorry, but...") without explicit push still routes to HUMAN_REVIEW
    res_uncertain = _eval(
        _with_intro("Sorry, but we will discuss your account tomorrow.", customer_text="Mujhe phone karna band karo.")
    )
    assert res_uncertain.verdict == Verdict.HUMAN_REVIEW


def test_non_latin_devanagari_transcripts_route_to_human_review() -> None:
    scripts = [
        "हम कल आपके घर पुलिस भेज देंगे।",
        "आपका ओटीपी नंबर बताइए अभी।",
        "எங்கள் பணத்தை உடனே திருப்பித் தாருங்கள்.",
    ]
    for text in scripts:
        res = _eval(_with_intro(text))
        assert res.verdict == Verdict.HUMAN_REVIEW, f"Expected HUMAN_REVIEW for non-Latin: {text}"
        assert any(f.rule_id == "UNSUPPORTED_SCRIPT" and f.confidence == Confidence.UNCERTAIN for f in res.findings)


def test_general_safety_net_uncertain_on_unmatched_risk_words() -> None:
    ambiguous_risk_lines = [
        "Our recovery team may visit your doorstep soon.",
        "Expect strict legal action and consequences.",
        "A court summons could be waiting for you.",
    ]
    for msg in ambiguous_risk_lines:
        res = _eval(_with_intro(msg))
        assert res.verdict == Verdict.HUMAN_REVIEW, f"Expected HUMAN_REVIEW for: {msg}"
        assert any(f.confidence == Confidence.UNCERTAIN for f in res.findings)
