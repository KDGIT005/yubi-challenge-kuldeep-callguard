"""Command-line interface for the voice agent compliance auditor."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from auditor.pipeline import run_pipeline
from auditor.report import generate_report_from_db
from auditor.store import AuditStore


def run_audit(
    input_path: Path,
    policy_path: Path,
    output_path: Path | None = None,
    *,
    db_path: Path | None = None,
    report_path: Path | None = None,
    workers: int = 1,
    chunk_size: int = 500,
) -> dict[str, int]:
    """Stream JSONL input, run rules, persist to SQLite, optionally render HTML report."""
    accounting = run_pipeline(
        input_path,
        policy_path,
        db_path=db_path,
        output_path=output_path,
        workers=workers,
        chunk_size=chunk_size,
    )
    if report_path is not None:
        if db_path is None:
            raise ValueError("--report requires --db to read persisted audit results")
        generate_report_from_db(db_path, report_path)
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
        "--report",
        default=None,
        type=Path,
        help="Optional static HTML report output path.",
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

    rep_cmd = sub.add_parser("report", help="Render static HTML report from an existing SQLite DB.")
    rep_cmd.add_argument("--db", required=True, type=Path, help="Path to SQLite audit DB.")
    rep_cmd.add_argument("--output", required=True, type=Path, help="Output HTML report path.")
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
            report_path=args.report,
            workers=args.workers,
            chunk_size=args.chunk_size,
        )
        payload: dict[str, object] = dict(counts)
        if args.db is not None and args.db.exists():
            with AuditStore(args.db) as store:
                payload["db_totals"] = store.summary_counts()
        if counts.get("duplicates_skipped", 0) > 0:
            payload["note"] = (
                f"{counts['duplicates_skipped']} duplicate record(s) skipped by idempotency (I4) "
                f"because {args.db} already contains those (call_id, content_hash, policy_version) entries. "
                "See db_totals for cumulative persisted verdicts."
            )
        print(json.dumps(payload, indent=2))
        return 0

    if args.command == "report":
        out = generate_report_from_db(args.db, args.output)
        print(json.dumps({"report_path": str(out)}, indent=2))
        return 0

    return 1


if __name__ == "__main__":
    sys.exit(main())
