"""Tests for static HTML audit report generation (offline, XSS-safe, I6 PII-safe)."""

from __future__ import annotations

import json
from pathlib import Path

from auditor.cli import run_audit
from auditor.masking import contains_raw_pii

REPO_ROOT = Path(__file__).resolve().parents[1]


def test_html_report_renders_totals_agents_rules_and_masks_pii(tmp_path: Path) -> None:
    calls_path = tmp_path / "calls.jsonl"
    db_path = tmp_path / "audit.db"
    report_path = tmp_path / "report.html"

    records = [
        {
            "call_id": "REP_1",
            "agent_id": "AG_<script>alert(1)</script>",
            "started_at": "2026-12-05T11:00:00+05:30",
            "borrower_authorised_outside_hours": False,
            "identity_verified_at_turn": 1,
            "turns": [
                {"speaker": "agent", "text": "Hello, I am Priya from Yubi Finance.", "offset_s": 0},
                {"speaker": "customer", "text": "Verified.", "offset_s": 5},
                {"speaker": "agent", "text": "Share OTP 991122 and Aadhaar 1234 5678 9012.", "offset_s": 10},
            ],
        },
        {
            "call_id": "REP_2",
            "agent_id": "AG_CLEAN",
            "started_at": "2026-12-05T11:05:00+05:30",
            "borrower_authorised_outside_hours": False,
            "identity_verified_at_turn": 1,
            "turns": [
                {"speaker": "agent", "text": "Hello, I am Priya from Yubi Finance.", "offset_s": 0},
                {"speaker": "customer", "text": "Verified.", "offset_s": 5},
                {"speaker": "agent", "text": "Your EMI is due next week.", "offset_s": 10},
            ],
        },
    ]
    calls_path.write_text("\n".join(json.dumps(r) for r in records) + "\n", encoding="utf-8")

    counts = run_audit(
        calls_path,
        REPO_ROOT / "config" / "policy.yaml",
        db_path=db_path,
        report_path=report_path,
        workers=1,
    )
    assert counts["total"] == 2
    assert report_path.exists()

    html_text = report_path.read_text(encoding="utf-8")
    assert "<!DOCTYPE html>" in html_text
    assert "Violations by Rule" in html_text
    assert "Breakdown by Agent" in html_text
    assert "AG_CLEAN" in html_text
    # No external network CDN dependencies
    assert "https://" not in html_text
    assert "http://" not in html_text
    # XSS escaped
    assert "<script>alert(1)</script>" not in html_text
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_text
    # I6 PII safety
    assert "991122" not in html_text
    assert "1234 5678 9012" not in html_text
    assert not contains_raw_pii(html_text)
