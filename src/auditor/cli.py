"""Command-line interface for the voice agent compliance auditor."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from auditor.pipeline import run_pipeline


def run_audit(
    input_path: Path,
    policy_path: Path,
    output_path: Path | None = None,
    *,
    db_path: Path | None = None,
    workers: int = 1,
    chunk_size: int = 500,
) -> dict[str, int]:
    """Stream JSONL input, run rules (optionally in parallel), persist to SQLite, and return counts."""
    accounting = run_pipeline(
        input_path,
        policy_path,
        db_path=db_path,
        output_path=output_path,
        workers=workers,
        chunk_size=chunk_size,
    )
    return accounting.to_dict()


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
    audit_cmd.add_argument(
        "--db",
        default=Path("output/audit.db"),
        type=Path,
        help="SQLite database path for idempotent result storage.",
    )
    audit_cmd.add_argument(
        "--workers",
        default=1,
        type=int,
        help="Number of multiprocessing worker processes.",
    )
    audit_cmd.add_argument(
        "--chunk-size",
        default=500,
        type=int,
        help="Lines per batch chunk.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "audit":
        counts = run_audit(
            args.input,
            args.policy,
            args.output,
            db_path=args.db,
            workers=args.workers,
            chunk_size=args.chunk_size,
        )
        print(json.dumps(counts, indent=2))
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
