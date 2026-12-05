"""Property-based and system tests proving invariants I1 through I7."""

from __future__ import annotations

import json
from pathlib import Path

from hypothesis import given, settings, strategies as st

from auditor.cli import run_audit
from auditor.engine import apply_downstream_findings, compute_verdict, evaluate_item
from auditor.ingest import parse_jsonl_line
from auditor.masking import contains_raw_pii
from auditor.models import Confidence, Finding, Severity, Verdict, load_policy
from auditor.store import AuditStore

REPO_ROOT = Path(__file__).resolve().parents[1]
POLICY = load_policy(REPO_ROOT / "config" / "policy.yaml")

_FINDING_ST = st.builds(
    Finding,
    rule_id=st.sampled_from(["R1", "R2", "R3", "R4", "R5", "R6", "R7", "R8"]),
    severity=st.sampled_from(list(Severity)),
    confidence=st.sampled_from(list(Confidence)),
    turn_index=st.one_of(st.none(), st.integers(min_value=0, max_value=10)),
    evidence=st.just("safe masked evidence"),
)

_TEXT_POOL = [
    "Hello, I am Priya from Yubi Finance.",
    "Yes, DOB verified.",
    "Your EMI of Rs 4500 is due next week.",
    "We will send police to your home.",
    "Please share your OTP 554433.",
    "Stop calling me, wrong number.",
    "You still have to pay today.",
    "We will not call the police.",
]


def _make_call_json(call_id: str, hour: int, agent_text: str) -> str:
    return json.dumps({
        "call_id": call_id,
        "agent_id": "AG_PROP",
        "started_at": f"2026-12-05T{hour:02d}:15:00+05:30",
        "borrower_authorised_outside_hours": False,
        "identity_verified_at_turn": 1,
        "turns": [
            {"speaker": "agent", "text": "Hello, I am Priya from Yubi Finance.", "offset_s": 0},
            {"speaker": "customer", "text": "Verified.", "offset_s": 5},
            {"speaker": "agent", "text": agent_text, "offset_s": 10},
        ],
    })


@settings(max_examples=40, deadline=None)
@given(
    records=st.lists(
        st.tuples(
            st.integers(min_value=1, max_value=8),
            st.integers(min_value=0, max_value=23),
            st.sampled_from(_TEXT_POOL),
            st.booleans(),
        ),
        min_size=1,
        max_size=25,
    )
)
def test_i1_and_i2_accounting_and_fail_closed(records, tmp_path_factory) -> None:
    tmp_dir = tmp_path_factory.mktemp("i1")
    in_file = tmp_dir / "calls.jsonl"
    db_file = tmp_dir / "audit.db"

    lines: list[str] = []
    for cid, hour, text, make_bad in records:
        if make_bad:
            lines.append("{malformed_json" if cid % 2 == 0 else json.dumps({"call_id": f"BAD_{cid}", "turns": []}))
        else:
            lines.append(_make_call_json(f"C_{cid}", hour, text))
    in_file.write_text("\n".join(lines) + "\n", encoding="utf-8")

    counts = run_audit(in_file, REPO_ROOT / "config" / "policy.yaml", db_path=db_file, workers=1)

    # I1: exact accounting
    assert (
        counts["PASS"] + counts["FAIL"] + counts["HUMAN_REVIEW"] + counts["duplicates_skipped"]
        == counts["total"]
    )
    assert counts["total"] == len(lines)

    # I2: quarantined lines never yield PASS
    with AuditStore(db_file) as store:
        for row in store.fetch_all_results():
            if row["quarantined"]:
                assert row["verdict"] == Verdict.HUMAN_REVIEW.value


def test_i3_deterministic_across_workers_and_input_order(tmp_path: Path) -> None:
    lines = [
        _make_call_json(f"DET_{i}", (7 + i) % 24, _TEXT_POOL[i % len(_TEXT_POOL)])
        for i in range(40)
    ]
    f1 = tmp_path / "forward.jsonl"
    f2 = tmp_path / "reverse.jsonl"
    f1.write_text("\n".join(lines) + "\n", encoding="utf-8")
    f2.write_text("\n".join(reversed(lines)) + "\n", encoding="utf-8")

    out1 = tmp_path / "out_w1.jsonl"
    out2 = tmp_path / "out_w2.jsonl"
    out3 = tmp_path / "out_rev.jsonl"

    run_audit(f1, REPO_ROOT / "config" / "policy.yaml", out1, db_path=tmp_path / "d1.db", workers=1)
    run_audit(f1, REPO_ROOT / "config" / "policy.yaml", out2, db_path=tmp_path / "d2.db", workers=2)
    run_audit(f2, REPO_ROOT / "config" / "policy.yaml", out3, db_path=tmp_path / "d3.db", workers=2)

    r1 = {json.loads(line)["call_id"]: json.loads(line) for line in out1.read_text(encoding="utf-8").splitlines()}
    r2 = {json.loads(line)["call_id"]: json.loads(line) for line in out2.read_text(encoding="utf-8").splitlines()}
    r3 = {json.loads(line)["call_id"]: json.loads(line) for line in out3.read_text(encoding="utf-8").splitlines()}

    assert r1 == r2
    assert r1 == r3


@settings(max_examples=100, deadline=None)
@given(base_findings=st.lists(_FINDING_ST, max_size=8), extra=_FINDING_ST)
def test_i5_verdict_monotonicity(base_findings: list[Finding], extra: Finding) -> None:
    v_before = compute_verdict(base_findings, POLICY)
    v_after = compute_verdict(base_findings + [extra], POLICY)
    assert v_after.rank >= v_before.rank


def test_i6_zero_raw_pii_in_results_logs_and_db(tmp_path: Path) -> None:
    raw_secret_line = _make_call_json(
        "PII_CALL",
        11,
        "Read Aadhaar 9988 7766 5544, PAN ZZZZZ9999Z, card 4111-2222-3333-4444, phone 9876543210, OTP 776655.",
    )
    in_file = tmp_path / "pii.jsonl"
    out_file = tmp_path / "out.jsonl"
    db_file = tmp_path / "pii.db"
    in_file.write_text(raw_secret_line + "\n", encoding="utf-8")

    counts = run_audit(in_file, REPO_ROOT / "config" / "policy.yaml", out_file, db_path=db_file, workers=1)
    assert counts["FAIL"] == 1

    out_text = out_file.read_text(encoding="utf-8")
    for raw_secret in ("9988 7766 5544", "ZZZZZ9999Z", "4111-2222-3333-4444", "9876543210", "776655"):
        assert raw_secret not in out_text
    for line in out_text.splitlines():
        rec = json.loads(line)
        for f in rec["findings"]:
            assert not contains_raw_pii(f["evidence"])

    with AuditStore(db_file) as store:
        rows = store.fetch_all_results()
    db_text = json.dumps(rows)
    for raw_secret in ("9988 7766 5544", "ZZZZZ9999Z", "4111-2222-3333-4444", "9876543210", "776655"):
        assert raw_secret not in db_text
    for row in rows:
        for f in row["findings"]:
            assert not contains_raw_pii(f["evidence"])


@settings(max_examples=50, deadline=None)
@given(
    extra=st.lists(
        st.builds(
            Finding,
            rule_id=st.just("LLM_ADVISORY"),
            severity=st.sampled_from(list(Severity)),
            confidence=st.just(Confidence.UNCERTAIN),
            turn_index=st.just(0),
            evidence=st.just("Downstream uncertain note"),
        ),
        min_size=1,
        max_size=3,
    )
)
def test_i7_confirmed_findings_never_removed_or_downgraded(extra: list[Finding]) -> None:
    item = parse_jsonl_line(_make_call_json("I7_CALL", 21, "We will send police."), 1)
    base = evaluate_item(item, POLICY)
    confirmed_before = [f for f in base.findings if f.confidence == Confidence.CONFIRMED]
    assert confirmed_before

    updated = apply_downstream_findings(base, extra, POLICY)
    for cf in confirmed_before:
        assert cf in updated.findings
    assert updated.verdict.rank >= base.verdict.rank
