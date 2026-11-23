"""Shared helpers for ingest parsers."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator


class ParseError(ValueError):
    """Raised when a file is clearly not in the expected format."""


def to_naive_utc(value: datetime) -> datetime:
    """Normalise a datetime to naive UTC.

    The engine compares timestamps across sources, so mixing timezone-aware and
    naive values would raise at correlation time. Aware values are converted to
    UTC and stripped; naive values are assumed to be UTC already.
    """
    if value.tzinfo is None:
        return value
    return value.astimezone(timezone.utc).replace(tzinfo=None)


def parse_iso(value: str) -> datetime | None:
    """Parse an ISO-8601 timestamp, tolerating a trailing ``Z``."""
    text = value.strip().replace("Z", "+00:00")
    try:
        return to_naive_utc(datetime.fromisoformat(text))
    except ValueError:
        return None


def iter_lines(path: Path | str) -> Iterator[tuple[int, str]]:
    """Yield ``(line_number, line)`` for a text log, skipping blank lines."""
    with Path(path).open(encoding="utf-8", errors="replace") as handle:
        for number, line in enumerate(handle, start=1):
            stripped = line.strip()
            if stripped:
                yield number, stripped
