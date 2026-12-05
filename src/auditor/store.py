"""SQLite persistence layer with idempotency, conflict detection, and PII safety (I4, I6)."""

from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable

from auditor.masking import mask_identifier, mask_pii
from auditor.models import AuditResult, Confidence, Finding, Severity, Verdict


@dataclass
class RunAccounting:
    """Exact accounting for a batch run (I1)."""

    total: int = 0
    PASS: int = 0
    FAIL: int = 0
    HUMAN_REVIEW: int = 0
    duplicates_skipped: int = 0
    quarantined: int = 0
    conflicts_detected: int = 0

    def to_dict(self) -> dict[str, int]:
        return {
            "total": self.total,
            "PASS": self.PASS,
            "FAIL": self.FAIL,
            "HUMAN_REVIEW": self.HUMAN_REVIEW,
            "duplicates_skipped": self.duplicates_skipped,
            "quarantined": self.quarantined,
            "conflicts_detected": self.conflicts_detected,
        }


class AuditStore:
    """Single-writer SQLite store enforcing (call_id, content_hash, policy_version) uniqueness."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        if str(self.db_path) != ":memory:":
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(str(self.db_path))
        self.conn.row_factory = sqlite3.Row
        self._configure()
        self._init_schema()

    def _configure(self) -> None:
        self.conn.execute("PRAGMA journal_mode=WAL;")
        self.conn.execute("PRAGMA synchronous=NORMAL;")
        self.conn.execute("PRAGMA temp_store=MEMORY;")

    def _init_schema(self) -> None:
        with self.conn:
            self.conn.execute(
                """
                CREATE TABLE IF NOT EXISTS audit_results (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    call_id TEXT NOT NULL,
                    agent_id TEXT NOT NULL,
                    content_hash TEXT NOT NULL,
                    policy_version TEXT NOT NULL,
                    verdict TEXT NOT NULL CHECK(verdict IN ('PASS', 'HUMAN_REVIEW', 'FAIL')),
                    findings_json TEXT NOT NULL,
                    quarantined INTEGER NOT NULL DEFAULT 0,
                    quarantine_reason TEXT,
                    conflict_flag INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL,
                    UNIQUE(call_id, content_hash, policy_version)
                );
                """
            )
            self.conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_audit_call_policy
                ON audit_results(call_id, policy_version);
                """
            )
            self.conn.execute(
                """
                CREATE TABLE IF NOT EXISTS call_conflicts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    call_id TEXT NOT NULL,
                    policy_version TEXT NOT NULL,
                    existing_content_hash TEXT NOT NULL,
                    new_content_hash TEXT NOT NULL,
                    detected_at TEXT NOT NULL,
                    UNIQUE(call_id, policy_version, existing_content_hash, new_content_hash)
                );
                """
            )

    def close(self) -> None:
        self.conn.close()

    def __enter__(self) -> "AuditStore":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

    def write_batch(self, results: Iterable[AuditResult], accounting: RunAccounting | None = None) -> RunAccounting:
        """Persist a batch of AuditResults in a single transaction, enforcing I1, I4, and I6."""
        stats = accounting if accounting is not None else RunAccounting()
        now_iso = datetime.now(timezone.utc).isoformat()

        with self.conn:
            cur = self.conn.cursor()
            for res in results:
                stats.total += 1
                safe_call_id = mask_identifier(res.call_id)
                safe_agent_id = mask_identifier(res.agent_id)
                # Check exact idempotency key (call_id, content_hash, policy_version)
                existing_exact = cur.execute(
                    """
                    SELECT 1 FROM audit_results
                    WHERE call_id = ? AND content_hash = ? AND policy_version = ?
                    LIMIT 1
                    """,
                    (safe_call_id, res.content_hash, res.policy_version),
                ).fetchone()

                if existing_exact is not None:
                    stats.duplicates_skipped += 1
                    continue

                # Check if same call_id + policy_version exists with different content_hash
                other_row = cur.execute(
                    """
                    SELECT content_hash FROM audit_results
                    WHERE call_id = ? AND policy_version = ? AND content_hash != ?
                    LIMIT 1
                    """,
                    (safe_call_id, res.policy_version, res.content_hash),
                ).fetchone()

                conflict_flag = 0
                if other_row is not None:
                    conflict_flag = 1
                    stats.conflicts_detected += 1
                    cur.execute(
                        """
                        INSERT OR IGNORE INTO call_conflicts
                        (call_id, policy_version, existing_content_hash, new_content_hash, detected_at)
                        VALUES (?, ?, ?, ?, ?)
                        """,
                        (
                            safe_call_id,
                            res.policy_version,
                            other_row["content_hash"],
                            res.content_hash,
                            now_iso,
                        ),
                    )
                    cur.execute(
                        """
                        UPDATE audit_results
                        SET conflict_flag = 1
                        WHERE call_id = ? AND policy_version = ?
                        """,
                        (safe_call_id, res.policy_version),
                    )

                # Defense-in-depth PII masking right at storage boundary (I6)
                safe_findings = [
                    {
                        "rule_id": f.rule_id,
                        "severity": f.severity.value,
                        "confidence": f.confidence.value,
                        "turn_index": f.turn_index,
                        "evidence": mask_pii(f.evidence),
                    }
                    for f in res.findings
                ]
                safe_reason = mask_pii(res.quarantine_reason) if res.quarantine_reason else None

                cur.execute(
                    """
                    INSERT INTO audit_results
                    (call_id, agent_id, content_hash, policy_version, verdict,
                     findings_json, quarantined, quarantine_reason, conflict_flag, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        safe_call_id,
                        safe_agent_id,
                        res.content_hash,
                        res.policy_version,
                        res.verdict.value,
                        json.dumps(safe_findings, ensure_ascii=False),
                        1 if res.quarantined else 0,
                        safe_reason,
                        conflict_flag,
                        now_iso,
                    ),
                )

                if res.verdict == Verdict.PASS:
                    stats.PASS += 1
                elif res.verdict == Verdict.FAIL:
                    stats.FAIL += 1
                else:
                    stats.HUMAN_REVIEW += 1

                if res.quarantined:
                    stats.quarantined += 1

        return stats

    def fetch_all_results(self) -> list[dict]:
        """Return stored audit records for reporting or verification."""
        rows = self.conn.execute(
            """
            SELECT call_id, agent_id, content_hash, policy_version, verdict,
                   findings_json, quarantined, quarantine_reason, conflict_flag, created_at
            FROM audit_results
            ORDER BY id ASC
            """
        ).fetchall()
        out: list[dict] = []
        for row in rows:
            item = dict(row)
            item["findings"] = json.loads(item.pop("findings_json"))
            item["quarantined"] = bool(item["quarantined"])
            item["conflict_flag"] = bool(item["conflict_flag"])
            out.append(item)
        return out

    def fetch_conflicts(self) -> list[dict]:
        rows = self.conn.execute(
            """
            SELECT call_id, policy_version, existing_content_hash, new_content_hash, detected_at
            FROM call_conflicts
            ORDER BY id ASC
            """
        ).fetchall()
        return [dict(r) for r in rows]

    def summary_counts(self) -> dict[str, int]:
        row = self.conn.execute(
            """
            SELECT
                COUNT(*) AS stored_total,
                COALESCE(SUM(CASE WHEN verdict = 'PASS' THEN 1 ELSE 0 END), 0) AS pass_count,
                COALESCE(SUM(CASE WHEN verdict = 'FAIL' THEN 1 ELSE 0 END), 0) AS fail_count,
                COALESCE(SUM(CASE WHEN verdict = 'HUMAN_REVIEW' THEN 1 ELSE 0 END), 0) AS review_count,
                COALESCE(SUM(quarantined), 0) AS quarantined_count,
                COALESCE(SUM(conflict_flag), 0) AS conflicted_rows
            FROM audit_results
            """
        ).fetchone()
        return {
            "stored_total": int(row["stored_total"]),
            "PASS": int(row["pass_count"]),
            "FAIL": int(row["fail_count"]),
            "HUMAN_REVIEW": int(row["review_count"]),
            "quarantined": int(row["quarantined_count"]),
            "conflicted_rows": int(row["conflicted_rows"]),
        }
