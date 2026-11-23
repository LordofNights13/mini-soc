"""Parser for Zeek logs in JSON-lines format (``conn``, ``http``, ``dns``, ...).

Zeek is the cheapest way to get network telemetry into a home lab, and its
JSON output needs almost no normalisation: the four-tuple just has to be
renamed onto the shared event fields.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from ..models import Event
from .base import ParseError, iter_lines, parse_iso

SOURCE = "zeek"

_PATH_HINTS = (
    ("uri", "http"),
    ("query", "dns"),
    ("conn_state", "conn"),
    ("note", "notice"),
    ("subject", "x509"),
)


def _timestamp(value: Any) -> datetime | None:
    if value is None:
        return None
    if isinstance(value, (int, float)):
        return datetime.fromtimestamp(float(value), tz=timezone.utc).replace(tzinfo=None)
    text = str(value)
    try:
        return datetime.fromtimestamp(float(text), tz=timezone.utc).replace(tzinfo=None)
    except ValueError:
        return parse_iso(text)


def _log_kind(record: dict[str, Any]) -> str:
    path = record.get("_path")
    if path:
        return str(path)
    for key, kind in _PATH_HINTS:
        if key in record:
            return kind
    return "log"


def event_from_record(record: dict[str, Any]) -> Event | None:
    timestamp = _timestamp(record.get("ts"))
    if timestamp is None:
        return None

    kind = _log_kind(record)
    extra = {k: v for k, v in record.items() if v not in (None, "") and not k.startswith("id.")}
    extra["zeek_log"] = kind
    # Zeek reports bytes per direction; a single total is what rules care about.
    orig_bytes = record.get("orig_bytes") or 0
    resp_bytes = record.get("resp_bytes") or 0
    try:
        extra["total_bytes"] = int(orig_bytes) + int(resp_bytes)
    except (TypeError, ValueError):
        extra["total_bytes"] = 0

    return Event(
        timestamp=timestamp,
        source=SOURCE,
        event_type=f"zeek_{kind}",
        raw=json.dumps(record, ensure_ascii=False, default=str),
        host=record.get("_system_name") or record.get("host"),
        src_ip=record.get("id.orig_h"),
        src_port=_as_int(record.get("id.orig_p")),
        dest_ip=record.get("id.resp_h"),
        dest_port=_as_int(record.get("id.resp_p")),
        extra=extra,
    )


def _as_int(value: Any) -> int | None:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def parse(path: Path | str, **_: Any) -> Iterator[Event]:
    for number, line in iter_lines(path):
        if line.startswith("#"):  # Zeek TSV header lines
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ParseError(
                f"{Path(path).name}:{number}: not JSON. Zeek must be configured for "
                f"JSON output (@load policy/tuning/json-logs). {exc}"
            ) from exc
        event = event_from_record(record)
        if event is not None:
            yield event
