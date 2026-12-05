"""Tests for SQLite store idempotency, conflict detection, and PII safety (I4, I6)."""

from __future__ import annotations

import json
from pathlib import Path

from auditor.engine import evaluate_item
from auditor.ingest import parse_jsonl_line
from auditor.masking import contains_raw_pii
from auditor.models import load_policy
from auditor.store import AuditStore

REPO_ROOT = Path(__file__).resolve().parents[1]
POLICY = load_policy(REPO_ROOT / "config" / "policy.yaml")


def _make_result(call_id: str, text: str, *, policy=POLICY):
    payload = {
        "call_id": call_id,
        "agent_id": "AG_STORE",
        "started_at": "2026-12-05T10:00:00+05:30",
        "borrower_authorised_outside_hours": False,
        "identity_verified_at_turn": 1,
        "turns": [
            {"speaker": "agent", "text": "Hello, I am Priya from Yubi Finance.", "offset_s": 0},
            {"speaker": "customer", "text": "Verified.", "offset_s": 5},
            {"speaker": "agent", "text": text, "offset_s": 10},
        ],
    }
    return evaluate_item(parse_jsonl_line(json.dumps(payload), 1), policy)


def test_store_idempotency_and_policy_version_separation(tmp_path: Path) -> None:
    db_path = tmp_path / "audit.db"
    res1 = _make_result("C_001", "Your EMI is due.")
    policy_v2 = POLICY.model_copy(update={"policy_version": "2.0.0"})
    res1_v2 = _make_result("C_001", "Your EMI is due.", policy=policy_v2)

    with AuditStore(db_path) as store:
        s1 = store.write_batch([res1, res1])
        assert s1.total == 2
        assert s1.PASS == 1
        assert s1.duplicates_skipped == 1

        # Retry batch with same content & version -> skipped again
        s2 = store.write_batch([res1])
        assert s2.duplicates_skipped == 1
        assert s2.PASS == 0

        # Same call under new policy_version -> stored separately
        s3 = store.write_batch([res1_v2])
        assert s3.PASS == 1
        assert store.summary_counts()["stored_total"] == 2


def test_store_flags_content_conflict_for_same_call_id(tmp_path: Path) -> None:
    db_path = tmp_path / "conflict.db"
    r_a = _make_result("C_CONFLICT", "Please pay your EMI on time.")
    r_b = _make_result("C_CONFLICT", "We will send police to your home.")

    with AuditStore(db_path) as store:
        stats = store.write_batch([r_a, r_b])
        assert stats.conflicts_detected == 1
        conflicts = store.fetch_conflicts()
        assert len(conflicts) == 1
        assert conflicts[0]["call_id"] == "C_CONFLICT"
        rows = store.fetch_all_results()
        assert all(row["conflict_flag"] for row in rows)


def test_store_contains_no_raw_pii(tmp_path: Path) -> None:
    db_path = tmp_path / "pii.db"
    r_pii = _make_result(
        "C_PII",
        "Share OTP 482910 and confirm Aadhaar 1234 5678 9012 and PAN ABCDE1234F.",
    )
    with AuditStore(db_path) as store:
        store.write_batch([r_pii])
        rows = store.fetch_all_results()

    raw_db_dump = json.dumps(rows)
    for row in rows:
        assert not contains_raw_pii(row["quarantine_reason"] or "")
        for f in row["findings"]:
            assert not contains_raw_pii(f["evidence"])
    assert "482910" not in raw_db_dump
    assert "1234 5678 9012" not in raw_db_dump
    assert "ABCDE1234F" not in raw_db_dump
