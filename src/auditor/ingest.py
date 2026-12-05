"""Streaming JSONL transcript reader with SHA-256 hashing and fail-closed quarantine."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator

from pydantic import ValidationError

from auditor.models import CallRecord


@dataclass(frozen=True)
class IngestedItem:
    """Represents one streamed input line: either a valid CallRecord or a quarantine notice."""

    line_number: int
    content_hash: str
    call: CallRecord | None = None
    quarantine_call_id: str | None = None
    quarantine_agent_id: str = "UNKNOWN"
    quarantine_reason: str | None = None

    @property
    def is_quarantined(self) -> bool:
        return self.call is None


def compute_content_hash(payload: dict) -> str:
    """Deterministic SHA-256 over canonical JSON representation (ignoring key order/whitespace)."""
    canonical = json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _safe_validation_summary(exc: ValidationError) -> str:
    """Return structural field errors without echoing raw transcript values (I6 PII safety)."""
    parts: list[str] = []
    for err in exc.errors():
        loc = ".".join(str(x) for x in err.get("loc", ())) or "root"
        msg = err.get("msg", "validation error")
        parts.append(f"{loc}: {msg}")
    return "; ".join(parts[:5])


def parse_jsonl_line(raw_line: str, line_number: int) -> IngestedItem:
    """Parse and validate a single JSONL line; malformed inputs fail closed to quarantine."""
    stripped = raw_line.strip()
    raw_hash = hashlib.sha256(stripped.encode("utf-8", errors="replace")).hexdigest()

    try:
        parsed = json.loads(stripped)
    except json.JSONDecodeError as exc:
        return IngestedItem(
            line_number=line_number,
            content_hash=raw_hash,
            quarantine_call_id=f"QUARANTINE_LINE_{line_number}",
            quarantine_reason=f"Malformed JSON at line {line_number}: {exc.msg}",
        )

    if not isinstance(parsed, dict):
        return IngestedItem(
            line_number=line_number,
            content_hash=raw_hash,
            quarantine_call_id=f"QUARANTINE_LINE_{line_number}",
            quarantine_reason=f"Expected JSON object at line {line_number}, got {type(parsed).__name__}",
        )

    content_hash = compute_content_hash(parsed)
    raw_call_id = parsed.get("call_id")
    safe_call_id = (
        raw_call_id.strip()
        if isinstance(raw_call_id, str) and raw_call_id.strip()
        else f"QUARANTINE_LINE_{line_number}"
    )
    raw_agent_id = parsed.get("agent_id")
    safe_agent_id = (
        raw_agent_id.strip()
        if isinstance(raw_agent_id, str) and raw_agent_id.strip()
        else "UNKNOWN"
    )

    try:
        call = CallRecord.model_validate(parsed)
        return IngestedItem(
            line_number=line_number,
            content_hash=content_hash,
            call=call,
        )
    except ValidationError as exc:
        return IngestedItem(
            line_number=line_number,
            content_hash=content_hash,
            quarantine_call_id=safe_call_id,
            quarantine_agent_id=safe_agent_id,
            quarantine_reason=f"Schema validation failed: {_safe_validation_summary(exc)}",
        )


def iter_jsonl(path: str | Path) -> Iterator[IngestedItem]:
    """Stream a JSONL file line by line in O(1) memory, skipping blank lines."""
    file_path = Path(path)
    with file_path.open("r", encoding="utf-8", errors="replace") as handle:
        for line_number, line in enumerate(handle, start=1):
            if not line.strip():
                continue
            yield parse_jsonl_line(line, line_number)
