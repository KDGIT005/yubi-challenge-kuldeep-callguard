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


def _sanitize_utf8(text: str) -> str:
    """Replace any unpaired UTF-16 surrogates so downstream UTF-8 I/O and SQLite never fail."""
    return text.encode("utf-8", errors="replace").decode("utf-8")


def _safe_identifier(value: object, fallback: str) -> str:
    if isinstance(value, str):
        cleaned = _sanitize_utf8(value).strip()
        if cleaned:
            return cleaned[:256]
    return fallback


def compute_content_hash(payload: dict) -> str:
    """Deterministic SHA-256 over canonical JSON representation (ignoring key order/whitespace)."""
    canonical = json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8", errors="replace")).hexdigest()


def _safe_validation_summary(exc: ValidationError) -> str:
    """Return structural field errors without echoing raw transcript values (I6 PII safety)."""
    parts: list[str] = []
    for err in exc.errors():
        loc = ".".join(str(x) for x in err.get("loc", ())) or "root"
        msg = _sanitize_utf8(str(err.get("msg", "validation error")))
        parts.append(f"{loc}: {msg}")
    return "; ".join(parts[:5])


def _quarantine_item(
    line_number: int,
    content_hash: str,
    reason: str,
    *,
    call_id: str | None = None,
    agent_id: str = "UNKNOWN",
) -> IngestedItem:
    return IngestedItem(
        line_number=line_number,
        content_hash=content_hash,
        quarantine_call_id=call_id or f"QUARANTINE_LINE_{line_number}",
        quarantine_agent_id=agent_id,
        quarantine_reason=_sanitize_utf8(reason),
    )


def parse_jsonl_line(raw_line: str, line_number: int) -> IngestedItem:
    """Parse and validate a single JSONL line; malformed or pathological inputs quarantine cleanly."""
    stripped = raw_line.strip()
    raw_hash = hashlib.sha256(stripped.encode("utf-8", errors="replace")).hexdigest()

    try:
        parsed = json.loads(stripped)
    except json.JSONDecodeError as exc:
        return _quarantine_item(
            line_number,
            raw_hash,
            f"Malformed JSON at line {line_number}: {exc.msg}",
        )
    except (RecursionError, ValueError, MemoryError) as exc:
        return _quarantine_item(
            line_number,
            raw_hash,
            f"Pathological JSON at line {line_number} ({type(exc).__name__})",
        )
    except Exception as exc:
        return _quarantine_item(
            line_number,
            raw_hash,
            f"Unexpected JSON parse error at line {line_number} ({type(exc).__name__})",
        )

    if not isinstance(parsed, dict):
        return _quarantine_item(
            line_number,
            raw_hash,
            f"Expected JSON object at line {line_number}, got {type(parsed).__name__}",
        )

    safe_call_id = _safe_identifier(parsed.get("call_id"), f"QUARANTINE_LINE_{line_number}")
    safe_agent_id = _safe_identifier(parsed.get("agent_id"), "UNKNOWN")

    try:
        canonical = json.dumps(parsed, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    except (RecursionError, ValueError, TypeError, MemoryError) as exc:
        return _quarantine_item(
            line_number,
            raw_hash,
            f"Unserializable JSON structure at line {line_number} ({type(exc).__name__})",
            call_id=safe_call_id,
            agent_id=safe_agent_id,
        )

    try:
        canonical_bytes = canonical.encode("utf-8")
    except UnicodeEncodeError:
        content_hash = hashlib.sha256(canonical.encode("utf-8", errors="replace")).hexdigest()
        return _quarantine_item(
            line_number,
            content_hash,
            f"Invalid Unicode surrogate in JSON at line {line_number}",
            call_id=safe_call_id,
            agent_id=safe_agent_id,
        )

    content_hash = hashlib.sha256(canonical_bytes).hexdigest()

    try:
        call = CallRecord.model_validate(parsed)
        return IngestedItem(
            line_number=line_number,
            content_hash=content_hash,
            call=call,
        )
    except ValidationError as exc:
        return _quarantine_item(
            line_number,
            content_hash,
            f"Schema validation failed: {_safe_validation_summary(exc)}",
            call_id=safe_call_id,
            agent_id=safe_agent_id,
        )
    except (RecursionError, ValueError, TypeError, MemoryError) as exc:
        return _quarantine_item(
            line_number,
            content_hash,
            f"Validation aborted at line {line_number} ({type(exc).__name__})",
            call_id=safe_call_id,
            agent_id=safe_agent_id,
        )


def iter_jsonl(path: str | Path) -> Iterator[IngestedItem]:
    """Stream a JSONL file line by line in O(1) memory, skipping blank lines."""
    file_path = Path(path)
    with file_path.open("r", encoding="utf-8", errors="replace") as handle:
        for line_number, line in enumerate(handle, start=1):
            if not line.strip():
                continue
            yield parse_jsonl_line(line, line_number)
