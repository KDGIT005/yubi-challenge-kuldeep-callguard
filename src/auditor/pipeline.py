"""Streaming multiprocessing pipeline with single-writer SQLite persistence."""

from __future__ import annotations

import multiprocessing
from pathlib import Path
from typing import Iterator

from auditor.engine import evaluate_item
from auditor.ingest import parse_jsonl_line
from auditor.models import AuditResult, PolicyConfig, load_policy
from auditor.store import AuditStore, RunAccounting

_WORKER_POLICY: PolicyConfig | None = None


def _init_worker(policy: PolicyConfig) -> None:
    global _WORKER_POLICY
    _WORKER_POLICY = policy


def _process_chunk(chunk: list[tuple[int, str]]) -> list[AuditResult]:
    assert _WORKER_POLICY is not None
    policy = _WORKER_POLICY
    return [evaluate_item(parse_jsonl_line(raw_line, line_no), policy) for line_no, raw_line in chunk]


def _iter_line_chunks(path: Path, chunk_size: int) -> Iterator[list[tuple[int, str]]]:
    chunk: list[tuple[int, str]] = []
    with path.open("r", encoding="utf-8", errors="replace") as handle:
        for line_no, line in enumerate(handle, start=1):
            if not line.strip():
                continue
            chunk.append((line_no, line))
            if len(chunk) >= chunk_size:
                yield chunk
                chunk = []
    if chunk:
        yield chunk


def run_pipeline(
    input_path: Path,
    policy_path: Path,
    *,
    db_path: Path | None = None,
    output_path: Path | None = None,
    workers: int = 1,
    chunk_size: int = 500,
) -> RunAccounting:
    """Stream JSONL input, evaluate rules in worker processes, and persist in single writer."""
    policy = load_policy(policy_path)
    target_db = db_path if db_path is not None else ":memory:"
    accounting = RunAccounting()

    out_handle = None
    try:
        if output_path is not None:
            output_path.parent.mkdir(parents=True, exist_ok=True)
            out_handle = output_path.open("w", encoding="utf-8")

        with AuditStore(target_db) as store:
            if workers <= 1:
                for chunk in _iter_line_chunks(input_path, chunk_size):
                    results = [
                        evaluate_item(parse_jsonl_line(raw_line, line_no), policy)
                        for line_no, raw_line in chunk
                    ]
                    store.write_batch(results, accounting)
                    if out_handle is not None:
                        for res in results:
                            out_handle.write(res.model_dump_json() + "\n")
            else:
                with multiprocessing.Pool(
                    processes=workers,
                    initializer=_init_worker,
                    initargs=(policy,),
                ) as pool:
                    for results in pool.imap(_process_chunk, _iter_line_chunks(input_path, chunk_size)):
                        store.write_batch(results, accounting)
                        if out_handle is not None:
                            for res in results:
                                out_handle.write(res.model_dump_json() + "\n")
    finally:
        if out_handle is not None:
            out_handle.close()

    return accounting
