"""Parser for Windows event logs exported as JSON lines.

Three export shapes are accepted, because in practice you meet all of them:

* ``evtx_dump``/``EvtxECmd`` style  -> ``{"Event": {"System": {...}, "EventData": {...}}}``
* Winlogbeat / Elastic style        -> ``{"winlog": {"event_id": 1, "event_data": {...}}}``
* already-flat exports             -> ``{"EventID": 1, "Image": "...", ...}``

The parser flattens whichever shape it gets, then maps the event id to a
normalised ``event_type``. Sysmon and the Security channel reuse some ids
(Sysmon 1 vs Security 1102), so the channel/provider name breaks the tie.
"""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path
from typing import Any, Iterator

from ..models import Event
from .base import ParseError, iter_lines, parse_iso

SOURCE = "windows"

_SYSMON_TYPES = {
    1: "process_create",
    3: "network_connection",
    7: "image_loaded",
    8: "remote_thread_created",
    10: "process_access",
    11: "file_create",
    12: "registry_key_event",
    13: "registry_set_value",
    22: "dns_query",
    23: "file_delete",
}

_SECURITY_TYPES = {
    1102: "windows_log_cleared",
    4624: "windows_logon_success",
    4625: "windows_logon_failure",
    4648: "windows_explicit_credential_logon",
    4672: "windows_special_privileges_assigned",
    4688: "process_create",
    4698: "windows_scheduled_task_created",
    4720: "windows_user_created",
    4726: "windows_user_deleted",
    4728: "windows_user_added_to_global_group",
    4732: "windows_user_added_to_local_group",
    4740: "windows_account_locked_out",
    7045: "windows_service_installed",
}

_TIMESTAMP_KEYS = ("UtcTime", "SystemTime", "TimeCreated", "@timestamp", "timestamp")
_EVENT_ID_KEYS = ("EventID", "EventId", "event_id", "Event ID", "eventid")
_CHANNEL_KEYS = ("Channel", "channel", "Provider", "provider_name", "SourceName")
_HOST_KEYS = ("Computer", "ComputerName", "computer_name", "Hostname", "host")


def _first(data: dict[str, Any], keys: tuple[str, ...]) -> Any:
    for key in keys:
        if key in data and data[key] not in (None, ""):
            return data[key]
    return None


_TRANSPARENT_KEYS = (
    "#attributes",
    "Data",
    "data",
    "EventData",
    "event_data",
    "System",
    "UserData",
)
_NAME_KEYS = ("@Name", "Name", "@name", "name")


def _absorb_named_data(items: list[Any], flat: dict[str, Any]) -> bool:
    """Flatten EventData written as a list of named values.

    Some converters emit the raw XML shape, where every field is its own
    element: [{"@Name": "TargetUserName", "#text": "jdoe"}, ...]. Without this
    the whole EventData block would collapse to a single "@Name" key and every
    rule that reads a Windows field would miss.

    Returns True when the list was in that form and has been absorbed.
    """
    named = False
    for item in items:
        if not isinstance(item, dict):
            continue
        name = next((item[key] for key in _NAME_KEYS if key in item), None)
        if name is None:
            continue
        flat.setdefault(str(name), item.get("#text", item.get("text")))
        named = True
    return named


def _flatten(record: dict[str, Any]) -> dict[str, Any]:
    """Collapse the nested export shapes into one flat mapping."""
    flat: dict[str, Any] = {}

    def absorb(value: Any) -> None:
        if isinstance(value, dict):
            for key, item in value.items():
                if key in _TRANSPARENT_KEYS or isinstance(item, dict):
                    absorb(item)
                elif isinstance(item, list):
                    if not _absorb_named_data(item, flat):
                        flat.setdefault(key, item)
                else:
                    flat.setdefault(key, item)
        elif isinstance(value, list):
            if not _absorb_named_data(value, flat):
                for item in value:
                    absorb(item)

    absorb(record.get("Event", record))
    if "winlog" in record:
        absorb(record["winlog"])
    for key in ("@timestamp", "timestamp", "message"):
        if key in record:
            flat.setdefault(key, record[key])
    return flat


def _event_id(flat: dict[str, Any]) -> int | None:
    raw = _first(flat, _EVENT_ID_KEYS)
    if isinstance(raw, dict):  # {"#text": "1"}
        raw = raw.get("#text")
    try:
        return int(raw)
    except (TypeError, ValueError):
        return None


def _timestamp(flat: dict[str, Any]) -> datetime | None:
    raw = _first(flat, _TIMESTAMP_KEYS)
    if isinstance(raw, dict):
        raw = raw.get("SystemTime") or raw.get("#text")
    if raw is None:
        return None
    return parse_iso(str(raw))


def _basename(path: Any) -> str | None:
    if not path:
        return None
    return str(path).replace("/", "\\").rsplit("\\", 1)[-1]


def _classify(event_id: int, flat: dict[str, Any]) -> str:
    channel = str(_first(flat, _CHANNEL_KEYS) or "").casefold()
    if "sysmon" in channel:
        return _SYSMON_TYPES.get(event_id, f"sysmon_event_{event_id}")
    if "security" in channel:
        return _SECURITY_TYPES.get(event_id, f"security_event_{event_id}")
    if event_id in _SYSMON_TYPES and event_id < 100:
        return _SYSMON_TYPES[event_id]
    return _SECURITY_TYPES.get(event_id, f"windows_event_{event_id}")


def event_from_record(record: dict[str, Any]) -> Event | None:
    """Normalise one exported Windows record. Returns None if unusable."""
    flat = _flatten(record)
    event_id = _event_id(flat)
    timestamp = _timestamp(flat)
    if event_id is None or timestamp is None:
        return None

    event_type = _classify(event_id, flat)

    image = _first(flat, ("Image", "NewProcessName", "ProcessName", "process_name"))
    parent = _first(flat, ("ParentImage", "ParentProcessName", "parent_process_name"))
    user = _first(flat, ("User", "TargetUserName", "SubjectUserName", "AccountName", "user"))
    if isinstance(user, str) and "\\" in user:
        user = user.rsplit("\\", 1)[-1]
    src_ip = _first(flat, ("IpAddress", "SourceIp", "src_ip", "ClientAddress"))
    if src_ip in ("-", "::1", "127.0.0.1"):
        src_ip = str(src_ip)
    src_port = _first(flat, ("IpPort", "SourcePort"))
    dest_ip = _first(flat, ("DestinationIp", "dest_ip"))
    dest_port = _first(flat, ("DestinationPort", "dest_port"))

    extra = {
        key: value
        for key, value in flat.items()
        if key not in _TIMESTAMP_KEYS and value not in (None, "")
    }
    extra["event_id"] = event_id
    if image:
        extra["image"] = image
    if parent:
        extra["parent_image"] = parent

    return Event(
        timestamp=timestamp,
        source=SOURCE,
        event_type=event_type,
        raw=json.dumps(record, ensure_ascii=False, default=str),
        host=_first(flat, _HOST_KEYS),
        user=str(user) if user else None,
        src_ip=str(src_ip) if src_ip else None,
        src_port=_as_int(src_port),
        dest_ip=str(dest_ip) if dest_ip else None,
        dest_port=_as_int(dest_port),
        process=_basename(image),
        parent_process=_basename(parent),
        command_line=_first(flat, ("CommandLine", "command_line", "ProcessCommandLine")),
        extra=extra,
    )


def _as_int(value: Any) -> int | None:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def parse(path: Path | str, **_: Any) -> Iterator[Event]:
    """Yield events from a JSON-lines (or JSON array) Windows log export."""
    path = Path(path)
    text = path.read_text(encoding="utf-8", errors="replace").lstrip()
    if text.startswith("["):
        try:
            records = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ParseError(f"{path.name}: invalid JSON array: {exc}") from exc
        for record in records:
            event = event_from_record(record)
            if event is not None:
                yield event
        return

    for number, line in iter_lines(path):
        try:
            record = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ParseError(f"{path.name}:{number}: invalid JSON line: {exc}") from exc
        event = event_from_record(record)
        if event is not None:
            yield event
