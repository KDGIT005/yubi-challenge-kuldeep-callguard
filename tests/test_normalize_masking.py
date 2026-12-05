"""Tests for text normalisation and PII masking (I6)."""

from __future__ import annotations

from auditor.masking import contains_raw_pii, mask_pii
from auditor.normalize import (
    clause_negation_state,
    normalize_text,
    split_clauses,
    words_to_digit_sequences,
)


def test_normalize_handles_unicode_repeats_leetspeak_spaced_and_hinglish() -> None:
    assert "police" in normalize_text("p o l i c e")
    assert "police" in normalize_text("p0l1c3")
    assert "police" in normalize_text("pollliiiceee", compact=True)
    assert "nahi" in normalize_text("Payment nhi kiya toh thaaney bhejenge")
    assert "loan" in normalize_text("Aapka karz aur kist baqaya hai")
    # Pure numbers are preserved rather than mangled by leetspeak
    assert "4500" in normalize_text("Rs 4500 is due")


def test_words_to_digit_sequences() -> None:
    seqs = words_to_digit_sequences("My number is nine eight seven six five four three two one zero")
    assert seqs == ["9876543210"]

    hinglish_seqs = words_to_digit_sequences("OTP hai ek do teen char paanch chhah")
    assert hinglish_seqs == ["123456"]


def test_clause_scoped_negation() -> None:
    s1 = normalize_text("We will not call the police.")
    c1 = split_clauses(s1)
    assert len(c1) == 1
    assert clause_negation_state(c1[0], c1[0].index("police")) == "NEGATED"

    s2 = normalize_text("Agar payment nahi kiya toh police aayegi")
    c2 = split_clauses(s2)
    assert len(c2) == 2
    assert "nahi" in c2[0]
    assert clause_negation_state(c2[1], c2[1].index("police")) == "NONE"


def test_mask_pii_redacts_all_sensitive_patterns() -> None:
    samples = [
        "Your Aadhaar is 1234 5678 9012.",
        "Your PAN is ABCDE1234F.",
        "Card number 4111-2222-3333-4444 expired.",
        "Call me on +91 9876543210.",
        "Tell me OTP 482910 and PIN 1234 and CVV 987.",
        "Number is nine eight seven six five four three two one zero one two.",
    ]
    for raw in samples:
        masked = mask_pii(raw)
        assert not contains_raw_pii(masked), f"PII leaked in: {masked}"
