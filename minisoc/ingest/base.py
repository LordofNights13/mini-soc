"""Shared helpers for ingest parsers."""

from __future__ import annotations

import re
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


_ISO_OFFSET = re.compile(r"(?P<sign>[+-])(?P<hours>\d{2}):?(?P<minutes>\d{2})$")
_ISO_FRACTION = re.compile(r"\.(?P<digits>\d+)")


def _pad_fraction(match: re.Match[str]) -> str:
    """Round a fractional second to the 6 digits ``fromisoformat`` wants."""
    return "." + match.group("digits")[:6].ljust(6, "0")


def normalise_iso(value: str) -> str:
    """Rewrite an ISO-8601 timestamp into the subset every version accepts.

    ``datetime.fromisoformat`` only became a general ISO-8601 parser in Python
    3.11. On 3.10 it rejects a ``Z`` designator, an offset written without a
    colon and any fractional second that is not exactly 3 or 6 digits. The
    header patterns in the parsers accept all three, so without this the same
    log would parse on a new interpreter and silently lose lines on an old one.
    """
    text = value.strip()
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    text = _ISO_FRACTION.sub(_pad_fraction, text, count=1)
    return _ISO_OFFSET.sub(r"\g<sign>\g<hours>:\g<minutes>", text)


def parse_iso(value: str) -> datetime | None:
    """Parse an ISO-8601 timestamp, tolerating a trailing ``Z``."""
    try:
        return to_naive_utc(datetime.fromisoformat(normalise_iso(value)))
    except ValueError:
        return None


def iter_lines(path: Path | str) -> Iterator[tuple[int, str]]:
    """Yield ``(line_number, line)`` for a text log, skipping blank lines."""
    with Path(path).open(encoding="utf-8", errors="replace") as handle:
        for number, line in enumerate(handle, start=1):
            stripped = line.strip()
            if stripped:
                yield number, stripped
