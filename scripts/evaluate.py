"""Evaluate rule precision, recall, and confusion matrices on synthetic and holdout datasets."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from auditor.engine import evaluate_item
from auditor.ingest import iter_jsonl
from auditor.models import load_policy

ALL_RULES = ("R1", "R2", "R3", "R4", "R5", "R6", "R7", "R8")


def evaluate_dataset(
    calls_path: Path,
    labels_path: Path,
    policy_path: Path,
) -> dict:
    """Compute per-rule TP/FP/FN/TN, precision, recall, and verdict confusion matrix."""
    policy = load_policy(policy_path)
    labels_by_id: dict[str, dict] = {}
    with labels_path.open("r", encoding="utf-8") as f:
        for line in f:
            if line.strip():
                obj = json.loads(line)
                labels_by_id[obj["call_id"]] = obj

    rule_cm: dict[str, dict[str, int]] = {
        r: {"tp": 0, "fp": 0, "fn": 0, "tn": 0} for r in ALL_RULES
    }
    verdict_cm: dict[str, dict[str, int]] = {
        exp: {"PASS": 0, "HUMAN_REVIEW": 0, "FAIL": 0}
        for exp in ("PASS", "HUMAN_REVIEW", "FAIL")
    }

    evaluated = 0
    for item in iter_jsonl(calls_path):
        res = evaluate_item(item, policy)
        if res.call_id not in labels_by_id:
            continue
        evaluated += 1
        lbl = labels_by_id[res.call_id]
        expected_rules = set(lbl.get("expected_rules", []))
        predicted_rules = {f.rule_id for f in res.findings if f.rule_id in ALL_RULES}

        for r in ALL_RULES:
            exp_pos = r in expected_rules
            pred_pos = r in predicted_rules
            if exp_pos and pred_pos:
                rule_cm[r]["tp"] += 1
            elif not exp_pos and pred_pos:
                rule_cm[r]["fp"] += 1
            elif exp_pos and not pred_pos:
                rule_cm[r]["fn"] += 1
            else:
                rule_cm[r]["tn"] += 1

        exp_v = lbl.get("expected_verdict", "PASS")
        if exp_v in verdict_cm:
            verdict_cm[exp_v][res.verdict.value] += 1

    per_rule_metrics: dict[str, dict] = {}
    for r, cm in rule_cm.items():
        tp, fp, fn = cm["tp"], cm["fp"], cm["fn"]
        precision = tp / (tp + fp) if (tp + fp) > 0 else 1.0
        recall = tp / (tp + fn) if (tp + fn) > 0 else 1.0
        per_rule_metrics[r] = {
            **cm,
            "precision": round(precision, 4),
            "recall": round(recall, 4),
        }

    return {
        "evaluated_calls": evaluated,
        "per_rule": per_rule_metrics,
        "verdict_confusion_matrix": verdict_cm,
    }


def _print_report(name: str, report: dict, *, caveat: str | None = None) -> None:
    print(f"\n=== Evaluation: {name} (n={report['evaluated_calls']}) ===")
    if caveat:
        print(f"CAVEAT: {caveat}")
    print(f"{'Rule':<6} {'TP':>6} {'FP':>6} {'FN':>6} {'TN':>6} {'Prec':>8} {'Recall':>8}")
    for rule_id in ALL_RULES:
        m = report["per_rule"][rule_id]
        print(
            f"{rule_id:<6} {m['tp']:>6} {m['fp']:>6} {m['fn']:>6} {m['tn']:>6} "
            f"{m['precision']:>8.4f} {m['recall']:>8.4f}"
        )
    print("\nVerdict Confusion Matrix (rows=expected, cols=predicted):")
    print(f"{'Exp \\ Pred':<14} {'PASS':>8} {'REVIEW':>8} {'FAIL':>8}")
    for exp in ("PASS", "HUMAN_REVIEW", "FAIL"):
        row = report["verdict_confusion_matrix"][exp]
        print(f"{exp:<14} {row['PASS']:>8} {row['HUMAN_REVIEW']:>8} {row['FAIL']:>8}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Evaluate precision, recall, and confusion matrices.")
    parser.add_argument("--synthetic-calls", type=Path, default=Path("data/bench/eval_calls.jsonl"))
    parser.add_argument("--synthetic-labels", type=Path, default=Path("data/bench/eval_labels.jsonl"))
    parser.add_argument("--holdout-calls", type=Path, default=Path("data/holdout/calls.jsonl"))
    parser.add_argument("--holdout-labels", type=Path, default=Path("data/holdout/labels.jsonl"))
    parser.add_argument("--policy", type=Path, default=Path("config/policy.yaml"))
    args = parser.parse_args()

    if args.synthetic_calls.exists() and args.synthetic_labels.exists():
        syn_rep = evaluate_dataset(args.synthetic_calls, args.synthetic_labels, args.policy)
        _print_report(
            "Synthetic Set",
            syn_rep,
            caveat="Synthetic scores are inflated because the generator and rules share assumptions.",
        )
    else:
        print("Synthetic dataset not found; generate it first with scripts/generate_data.py.")

    if args.holdout_calls.exists() and args.holdout_labels.exists():
        hold_rep = evaluate_dataset(args.holdout_calls, args.holdout_labels, args.policy)
        _print_report("Holdout Set", hold_rep)
    else:
        print("\nHoldout Set: data/holdout/calls.jsonl + labels.jsonl not present (reserved for hand-written holdout).")


if __name__ == "__main__":
    main()
