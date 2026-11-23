"""Shared builders for the test suite."""

from datetime import datetime, timedelta

from minisoc.models import Event

BASE_TIME = datetime(2026, 11, 23, 10, 0, 0)


def make_event(offset_seconds: int = 0, **fields) -> Event:
    """Build an Event with sensible defaults, offset from a fixed base time."""
    fields.setdefault("source", "auth_log")
    fields.setdefault("event_type", "ssh_auth_failure")
    extra = fields.pop("extra", {})
    return Event(
        timestamp=BASE_TIME + timedelta(seconds=offset_seconds),
        extra=extra,
        **fields,
    )
