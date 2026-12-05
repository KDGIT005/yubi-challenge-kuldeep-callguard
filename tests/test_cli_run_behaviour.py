"""Tests for Group 5 run behaviour: repeated-run clarity and Docker/Makefile portability."""

from __future__ import annotations

import json
from pathlib import Path

from auditor.cli import main

REPO_ROOT = Path(__file__).resolve().parents[1]


def test_cli_second_run_explains_idempotency_and_shows_db_totals(tmp_path: Path, capsys) -> None:
    db_path = tmp_path / "audit.db"
    out_path = tmp_path / "results.jsonl"
    rep_path = tmp_path / "report.html"
    args = [
        "audit",
        "--input",
        str(REPO_ROOT / "data" / "sample" / "calls.jsonl"),
        "--policy",
        str(REPO_ROOT / "config" / "policy.yaml"),
        "--output",
        str(out_path),
        "--db",
        str(db_path),
        "--report",
        str(rep_path),
    ]

    assert main(args) == 0
    first = json.loads(capsys.readouterr().out)
    assert first["total"] == 12
    assert first["PASS"] == 3
    assert first["FAIL"] == 5
    assert first["HUMAN_REVIEW"] == 4
    assert first["db_totals"]["stored_total"] == 12
    assert "note" not in first

    assert main(args) == 0
    second = json.loads(capsys.readouterr().out)
    assert second["total"] == 12
    assert second["duplicates_skipped"] == 12
    assert second["PASS"] == 0
    assert second["db_totals"]["stored_total"] == 12
    assert second["db_totals"]["PASS"] == 3
    assert second["db_totals"]["FAIL"] == 5
    assert second["db_totals"]["HUMAN_REVIEW"] == 4
    assert "idempotency" in second["note"].lower()


def test_dockerfile_and_makefile_support_linux_non_default_uid_and_windows() -> None:
    dockerfile = (REPO_ROOT / "Dockerfile").read_text(encoding="utf-8")
    makefile = (REPO_ROOT / "Makefile").read_text(encoding="utf-8")

    assert "HOME=/tmp" in dockerfile
    assert "cache_dir=/tmp/.pytest_cache" in dockerfile
    assert "chmod -R a+rX /app" in dockerfile

    assert "ifeq ($(OS),Windows_NT)" in makefile
    assert "--user $(shell id -u):$(shell id -g)" in makefile
    assert "--work-dir output/bench" in makefile
