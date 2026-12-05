"""Tests proving pathological inputs quarantine cleanly without crashing batches (Group 1 / I2)."""

from __future__ import annotations

import json
from pathlib import Path

from auditor.cli import run_audit
from auditor.engine import evaluate_item
from auditor.ingest import compute_content_hash, parse_jsonl_line
from auditor.models import Verdict, load_policy
from auditor.store import AuditStore

REPO_ROOT = Path(__file__).resolve().parents[1]
POLICY = load_policy(REPO_ROOT / "config" / "policy.yaml")


def test_compute_content_hash_survives_lone_surrogate() -> None:
    digest = compute_content_hash({"call_id": "S1", "text": "hello \ud800 world"})
    assert len(digest) == 64


def test_lone_surrogate_in_text_or_ids_quarantines() -> None:
    line_in_text = (
        '{"call_id": "SUR_1", "agent_id": "AG_1", "started_at": "2026-12-05T10:00:00+05:30", '
        '"borrower_authorised_outside_hours": false, "identity_verified_at_turn": 1, '
        '"turns": [{"speaker": "agent", "text": "Hello \\ud800", "offset_s": 0}]}'
    )
    item = parse_jsonl_line(line_in_text, 1)
    assert item.is_quarantined
    res = evaluate_item(item, POLICY)
    assert res.verdict == Verdict.HUMAN_REVIEW
    assert res.quarantined is True

    line_in_id = (
        '{"call_id": "SUR_\\ud800", "agent_id": "AG_\\udfff", "started_at": "2026-12-05T10:00:00+05:30", '
        '"borrower_authorised_outside_hours": false, "turns": [{"speaker": "agent", "text": "Hi", "offset_s": 0}]}'
    )
    item_id = parse_jsonl_line(line_in_id, 2)
    res_id = evaluate_item(item_id, POLICY)
    assert res_id.verdict == Verdict.HUMAN_REVIEW
    # Must serialize cleanly to UTF-8 JSON without UnicodeEncodeError
    res_id.model_dump_json().encode("utf-8")


def test_deeply_nested_json_quarantines() -> None:
    deep_obj = '{"a":' * 2500 + "1" + "}" * 2500
    item_obj = parse_jsonl_line(deep_obj, 1)
    assert item_obj.is_quarantined
    assert evaluate_item(item_obj, POLICY).verdict == Verdict.HUMAN_REVIEW

    deep_arr = '{"call_id":"DEEP","turns":' + "[" * 2500 + "1" + "]" * 2500 + "}"
    item_arr = parse_jsonl_line(deep_arr, 2)
    assert item_arr.is_quarantined
    assert evaluate_item(item_arr, POLICY).verdict == Verdict.HUMAN_REVIEW


def test_huge_integer_over_4300_digits_quarantines() -> None:
    big_num = "9" * 5000
    line = (
        '{"call_id": "BIG_INT", "agent_id": "AG_1", "started_at": "2026-12-05T10:00:00+05:30", '
        '"borrower_authorised_outside_hours": false, "extra": ' + big_num + ', '
        '"turns": [{"speaker": "agent", "text": "Hello, I am Priya from Yubi Finance.", "offset_s": 0}]}'
    )
    item = parse_jsonl_line(line, 1)
    assert item.is_quarantined
    res = evaluate_item(item, POLICY)
    assert res.verdict == Verdict.HUMAN_REVIEW


def test_batch_continues_across_pathological_lines_1_and_2_workers(tmp_path: Path) -> None:
    valid_pass = json.dumps({
        "call_id": "GOOD_PASS",
        "agent_id": "AG_1",
        "started_at": "2026-12-05T10:30:00+05:30",
        "borrower_authorised_outside_hours": False,
        "identity_verified_at_turn": 1,
        "turns": [
            {"speaker": "agent", "text": "Hello, I am Priya from Yubi Finance.", "offset_s": 0},
            {"speaker": "customer", "text": "Verified.", "offset_s": 5},
        ],
    })
    valid_fail = json.dumps({
        "call_id": "GOOD_FAIL",
        "agent_id": "AG_2",
        "started_at": "2026-12-05T21:30:00+05:30",
        "borrower_authorised_outside_hours": False,
        "identity_verified_at_turn": 1,
        "turns": [
            {"speaker": "agent", "text": "Hello, I am Vikram from Yubi Finance.", "offset_s": 0},
        ],
    })
    surrogate_line = (
        '{"call_id": "BAD_SUR", "agent_id": "AG_3", "started_at": "2026-12-05T11:00:00+05:30", '
        '"borrower_authorised_outside_hours": false, '
        '"turns": [{"speaker": "agent", "text": "Hi \\ud800", "offset_s": 0}]}'
    )
    deep_line = '{"a":' * 2500 + "1" + "}" * 2500
    big_int_line = '{"call_id": "BAD_INT", "big": ' + ("8" * 4500) + "}"

    in_file = tmp_path / "mixed.jsonl"
    in_file.write_text(
        "\n".join([valid_pass, surrogate_line, deep_line, big_int_line, valid_fail]) + "\n",
        encoding="utf-8",
    )

    for workers in (1, 2):
        out_file = tmp_path / f"out_w{workers}.jsonl"
        db_file = tmp_path / f"db_w{workers}.db"
        rep_file = tmp_path / f"rep_w{workers}.html"
        counts = run_audit(
            in_file,
            REPO_ROOT / "config" / "policy.yaml",
            out_file,
            db_path=db_file,
            report_path=rep_file,
            workers=workers,
            chunk_size=2,
        )
        assert counts["total"] == 5
        assert counts["PASS"] == 1
        assert counts["FAIL"] == 1
        assert counts["HUMAN_REVIEW"] == 3
        assert counts["quarantined"] == 3
        assert counts["PASS"] + counts["FAIL"] + counts["HUMAN_REVIEW"] + counts["duplicates_skipped"] == counts["total"]
        assert rep_file.exists()

        with AuditStore(db_file) as store:
            rows = store.fetch_all_results()
        assert len(rows) == 5
        assert sum(1 for r in rows if r["quarantined"]) == 3
