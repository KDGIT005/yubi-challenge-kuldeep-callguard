"""Multi-wording PII redaction tests for Group 4 (I6)."""

from __future__ import annotations

import json
from pathlib import Path

from auditor.cli import run_audit
from auditor.masking import contains_raw_pii, mask_identifier, mask_pii
from auditor.store import AuditStore

REPO_ROOT = Path(__file__).resolve().parents[1]


def test_mask_aadhaar_and_cards_with_dots_and_slashes() -> None:
    samples = [
        ("Aadhaar 1234.5678.9012 confirmed.", "1234.5678.9012"),
        ("Aadhaar 1234/5678/9012 confirmed.", "1234/5678/9012"),
        ("Card 4111.2222.3333.4444 declined.", "4111.2222.3333.4444"),
        ("Card 4111/2222/3333/4444 declined.", "4111/2222/3333/4444"),
    ]
    for raw, secret in samples:
        masked = mask_pii(raw)
        assert secret not in masked
        assert not contains_raw_pii(masked)


def test_mask_hinglish_and_reversed_otp_pin_cvv_without_masking_postal_pincode() -> None:
    secret_samples = [
        ("OTP aapka 482913 hai, jaldi batao.", "482913"),
        ("482913 is your otp, please share.", "482913"),
        ("482913 aapka otp hai.", "482913"),
        ("ATM PIN code is 7788 right now.", "7788"),
        ("Verification code 665544 sent.", "665544"),
    ]
    for raw, secret in secret_samples:
        masked = mask_pii(raw)
        assert secret not in masked, f"Secret leaked in: {masked}"
        assert not contains_raw_pii(masked)

    # Postal pin code must remain unflagged as credential PII
    postal = "My area pin code is 462001."
    assert "462001" in mask_pii(postal)


def test_mask_emails_loan_and_account_numbers() -> None:
    samples = [
        ("Email me at rahul.verma99@example.com today.", "rahul.verma99@example.com"),
        ("Loan number LN99887766 is overdue.", "LN99887766"),
        ("Your account no. 001122334455 is pending.", "001122334455"),
        ("A/C: 5566778899 has a bounce fee.", "5566778899"),
    ]
    for raw, secret in samples:
        masked = mask_pii(raw)
        assert secret not in masked, f"Secret leaked in: {masked}"
        assert not contains_raw_pii(masked)


def test_mask_phone_numbers_inside_call_id_and_agent_id(tmp_path: Path) -> None:
    # Distinct phone-containing call_ids remain distinct after masking (preserving I4)
    id1 = mask_identifier("CALL_9876543210")
    id2 = mask_identifier("CALL_9876543211")
    assert "9876543210" not in id1
    assert "9876543211" not in id2
    assert id1 != id2

    in_file = tmp_path / "id_pii.jsonl"
    out_file = tmp_path / "out.jsonl"
    db_file = tmp_path / "audit.db"
    rep_file = tmp_path / "report.html"

    rec = {
        "call_id": "CALL_9876543210",
        "agent_id": "AG_+919811223344",
        "started_at": "2026-12-05T11:30:00+05:30",
        "borrower_authorised_outside_hours": False,
        "identity_verified_at_turn": 1,
        "turns": [
            {"speaker": "agent", "text": "Hello, I am Priya from Yubi Finance.", "offset_s": 0},
            {"speaker": "customer", "text": "Verified.", "offset_s": 5},
            {"speaker": "agent", "text": "OTP aapka 482913 hai, email rahul@test.in pe bheja.", "offset_s": 10},
        ],
    }
    in_file.write_text(json.dumps(rec) + "\n", encoding="utf-8")

    run_audit(in_file, REPO_ROOT / "config" / "policy.yaml", out_file, db_path=db_file, report_path=rep_file)

    for artifact in (out_file.read_text(encoding="utf-8"), rep_file.read_text(encoding="utf-8")):
        for secret in ("9876543210", "9811223344", "482913", "rahul@test.in"):
            assert secret not in artifact

    with AuditStore(db_file) as store:
        db_dump = json.dumps(store.fetch_all_results())
    for secret in ("9876543210", "9811223344", "482913", "rahul@test.in"):
        assert secret not in db_dump
