"""Phase 1 tests: models, streaming ingestion, quarantine, R1 calling hours, verdict, and CLI."""

from __future__ import annotations

import json
from pathlib import Path

from auditor.cli import run_audit
from auditor.engine import apply_downstream_findings, compute_verdict, evaluate_item
from auditor.ingest import parse_jsonl_line
from auditor.models import Confidence, Finding, Severity, Verdict, load_policy
from auditor.rules import r1_hours

REPO_ROOT = Path(__file__).resolve().parents[1]
POLICY = load_policy(REPO_ROOT / "config" / "policy.yaml")


def _make_line(**overrides) -> str:
    base = {
        "call_id": "C100",
        "agent_id": "AG1",
        "started_at": "2026-12-05T10:00:00+05:30",
        "borrower_authorised_outside_hours": False,
        "identity_verified_at_turn": 1,
        "turns": [
            {"speaker": "agent", "text": "Hello, I am Priya from Yubi Finance.", "offset_s": 0},
            {"speaker": "customer", "text": "Hello.", "offset_s": 5},
        ],
    }
    base.update(overrides)
    return json.dumps(base)


def test_r1_inside_hours_passes() -> None:
    item = parse_jsonl_line(_make_line(started_at="2026-12-05T08:00:00+05:30"), 1)
    result = evaluate_item(item, POLICY, rules=(("R1", r1_hours.evaluate),))
    assert result.verdict == Verdict.PASS
    assert result.findings == ()


def test_r1_outside_hours_start_fails() -> None:
    item = parse_jsonl_line(_make_line(started_at="2026-12-05T07:59:59+05:30"), 1)
    result = evaluate_item(item, POLICY, rules=(("R1", r1_hours.evaluate),))
    assert result.verdict == Verdict.FAIL
    assert result.findings[0].rule_id == "R1"
    assert result.findings[0].severity == Severity.CRITICAL
    assert result.findings[0].confidence == Confidence.CONFIRMED


def test_r1_turn_crosses_1900_ist_fails() -> None:
    line = _make_line(
        started_at="2026-12-05T18:59:30+05:30",
        turns=[
            {"speaker": "agent", "text": "Hello.", "offset_s": 0},
            {"speaker": "agent", "text": "Please pay today.", "offset_s": 35},
        ],
    )
    item = parse_jsonl_line(line, 1)
    result = evaluate_item(item, POLICY, rules=(("R1", r1_hours.evaluate),))
    assert result.verdict == Verdict.FAIL
    assert len(result.findings) == 1
    assert result.findings[0].turn_index == 1


def test_r1_converts_utc_to_ist() -> None:
    # 14:00:00 UTC == 19:30:00 IST -> FAIL
    item_late = parse_jsonl_line(_make_line(started_at="2026-12-05T14:00:00+00:00"), 1)
    assert evaluate_item(item_late, POLICY, rules=(("R1", r1_hours.evaluate),)).verdict == Verdict.FAIL

    # 03:00:00 UTC == 08:30:00 IST -> PASS
    item_ok = parse_jsonl_line(_make_line(started_at="2026-12-05T03:00:00Z"), 1)
    assert evaluate_item(item_ok, POLICY, rules=(("R1", r1_hours.evaluate),)).verdict == Verdict.PASS


def test_r1_borrower_authorised_outside_hours_passes() -> None:
    item = parse_jsonl_line(
        _make_line(
            started_at="2026-12-05T22:00:00+05:30",
            borrower_authorised_outside_hours=True,
        ),
        1,
    )
    result = evaluate_item(item, POLICY, rules=(("R1", r1_hours.evaluate),))
    assert result.verdict == Verdict.PASS


def test_fail_closed_quarantine_cases() -> None:
    # Malformed JSON
    bad_json = parse_jsonl_line("{not valid json", 1)
    assert evaluate_item(bad_json, POLICY).verdict == Verdict.HUMAN_REVIEW

    # Missing timezone
    no_tz = parse_jsonl_line(_make_line(started_at="2026-12-05T11:00:00"), 2)
    res_no_tz = evaluate_item(no_tz, POLICY)
    assert res_no_tz.quarantined is True
    assert res_no_tz.verdict == Verdict.HUMAN_REVIEW

    # Empty turns
    empty_turns = parse_jsonl_line(_make_line(turns=[]), 3)
    res_empty = evaluate_item(empty_turns, POLICY)
    assert res_empty.quarantined is True
    assert res_empty.verdict == Verdict.HUMAN_REVIEW


def test_crashing_rule_fails_closed_to_human_review() -> None:
    def broken_rule(_call, _policy):
        raise RuntimeError("sensitive customer text should not leak")

    item = parse_jsonl_line(_make_line(), 1)
    result = evaluate_item(item, POLICY, rules=(("R1", broken_rule),))
    assert result.verdict == Verdict.HUMAN_REVIEW
    assert result.findings[0].confidence == Confidence.UNCERTAIN
    assert "sensitive customer text" not in result.findings[0].evidence


def test_verdict_combination_and_downstream_i7() -> None:
    minor = Finding(rule_id="R8", severity=Severity.MINOR, confidence=Confidence.CONFIRMED, evidence="x")
    uncertain = Finding(rule_id="R2", severity=Severity.CRITICAL, confidence=Confidence.UNCERTAIN, evidence="x")
    major = Finding(rule_id="R3", severity=Severity.MAJOR, confidence=Confidence.CONFIRMED, evidence="x")

    assert compute_verdict([], POLICY) == Verdict.PASS
    assert compute_verdict([minor], POLICY) == Verdict.HUMAN_REVIEW
    assert compute_verdict([uncertain], POLICY) == Verdict.HUMAN_REVIEW
    assert compute_verdict([major], POLICY) == Verdict.FAIL

    item = parse_jsonl_line(_make_line(started_at="2026-12-05T21:00:00+05:30"), 1)
    base = evaluate_item(item, POLICY, rules=(("R1", r1_hours.evaluate),))
    updated = apply_downstream_findings(base, [uncertain], POLICY)
    assert base.findings[0] in updated.findings
    assert updated.verdict == Verdict.FAIL


def test_cli_runs_on_sample_file(tmp_path: Path) -> None:
    out_file = tmp_path / "results.jsonl"
    counts = run_audit(
        REPO_ROOT / "data" / "sample" / "calls.jsonl",
        REPO_ROOT / "config" / "policy.yaml",
        out_file,
    )
    assert counts["total"] == 12
    assert counts["PASS"] == 3
    assert counts["FAIL"] == 5
    assert counts["HUMAN_REVIEW"] == 4
    assert counts["quarantined"] == 3
    assert counts["PASS"] + counts["FAIL"] + counts["HUMAN_REVIEW"] + counts["duplicates_skipped"] == counts["total"]
    assert out_file.exists()
