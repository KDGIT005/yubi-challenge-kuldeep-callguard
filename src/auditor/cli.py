"""Command-line interface for the voice agent compliance auditor."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from auditor.engine import evaluate_item
from auditor.ingest import iter_jsonl
from auditor.models import Verdict, load_policy


def run_audit(
    input_path: Path,
    policy_path: Path,
    output_path: Path | None = None,
) -> dict[str, int]:
    """Stream JSONL input, evaluate rules, optionally write JSONL results, and return counts."""
    policy = load_policy(policy_path)
    counts = {
        "total": 0,
        "PASS": 0,
        "FAIL": 0,
        "HUMAN_REVIEW": 0,
        "quarantined": 0,
        "duplicates_skipped": 0,
    }

    out_handle = None
    try:
        if output_path is not None:
            output_path.parent.mkdir(parents=True, exist_ok=True)
            out_handle = output_path.open("w", encoding="utf-8")

        for item in iter_jsonl(input_path):
            result = evaluate_item(item, policy)
            counts["total"] += 1
            counts[result.verdict.value] += 1
            if result.quarantined:
                counts["quarantined"] += 1

            if out_handle is not None:
                out_handle.write(result.model_dump_json() + "\n")
    finally:
        if out_handle is not None:
            out_handle.close()

    return counts


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="auditor",
        description="Offline compliance auditor for loan recovery voice-agent transcripts.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    audit_cmd = sub.add_parser("audit", help="Audit a JSONL transcript file.")
    audit_cmd.add_argument("--input", required=True, type=Path, help="Input JSONL file path.")
    audit_cmd.add_argument(
        "--policy",
        default=Path("config/policy.yaml"),
        type=Path,
        help="Path to policy.yaml.",
    )
    audit_cmd.add_argument(
        "--output",
        default=None,
        type=Path,
        help="Optional output JSONL path for per-call audit results.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "audit":
        counts = run_audit(args.input, args.policy, args.output)
        print(json.dumps(counts, indent=2))
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
