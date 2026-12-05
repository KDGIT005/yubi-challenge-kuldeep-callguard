"""Smoke tests for synthetic generator, evaluation script, and benchmark script."""

from __future__ import annotations

import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "scripts"))

from benchmark import run_benchmark
from evaluate import evaluate_dataset
from generate_data import generate_dataset


def test_generator_is_deterministic_with_seed(tmp_path: Path) -> None:
    p1 = tmp_path / "a.jsonl"
    p2 = tmp_path / "b.jsonl"
    generate_dataset(p1, count=50, seed=123)
    generate_dataset(p2, count=50, seed=123)
    assert p1.read_text(encoding="utf-8") == p2.read_text(encoding="utf-8")


def test_evaluate_dataset_computes_confusion_matrices(tmp_path: Path) -> None:
    calls = tmp_path / "calls.jsonl"
    labels = tmp_path / "labels.jsonl"
    generate_dataset(calls, count=200, seed=7, labels_path=labels)

    report = evaluate_dataset(calls, labels, REPO_ROOT / "config" / "policy.yaml")
    assert report["evaluated_calls"] == 200
    for rule_id, metrics in report["per_rule"].items():
        assert metrics["tp"] + metrics["fp"] + metrics["fn"] + metrics["tn"] == 200
        assert 0.0 <= metrics["precision"] <= 1.0
        assert 0.0 <= metrics["recall"] <= 1.0


def test_benchmark_smoke_run(tmp_path: Path) -> None:
    bench = run_benchmark(
        count=100,
        seed=42,
        policy_path=REPO_ROOT / "config" / "policy.yaml",
        work_dir=tmp_path,
        worker_counts=[1, 2],
    )
    assert bench["count"] == 100
    assert len(bench["runs"]) == 2
    assert bench["runs"][0]["accounting"]["total"] == 100
    assert bench["runs"][0]["process_peak_rss_mb"] is not None
    assert bench["per_call_latency_ms"]["p99_ms"] >= bench["per_call_latency_ms"]["p50_ms"]


def test_long_calls_20_to_60_turns_generate_and_evaluate_cleanly(tmp_path: Path) -> None:
    import json

    calls = tmp_path / "long_calls.jsonl"
    labels = tmp_path / "long_labels.jsonl"
    generate_dataset(calls, count=80, seed=99, labels_path=labels, min_turns=20, max_turns=60)

    lines = [json.loads(line) for line in calls.read_text(encoding="utf-8").splitlines()]
    assert len(lines) == 80
    assert all(20 <= len(rec["turns"]) <= 60 for rec in lines)

    report = evaluate_dataset(calls, labels, REPO_ROOT / "config" / "policy.yaml")
    assert report["evaluated_calls"] == 80
    for metrics in report["per_rule"].values():
        assert metrics["precision"] == 1.0
        assert metrics["recall"] == 1.0
