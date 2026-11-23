"""Parser for raw Windows ``.evtx`` files.

This needs the optional ``python-evtx`` dependency::

    pip install python-evtx

The usual alternative is to convert first and use the ``windows`` parser::

    evtx_dump.py Security.evtx > security.jsonl
    python -m minisoc run -i security.jsonl -s windows

Records are converted into the same ``{"Event": {"System": ..., "EventData": ...}}``
shape the ``windows`` parser already understands, so there is one normaliser.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Iterator
from xml.etree import ElementTree

from ..models import Event
from .windows import event_from_record

SOURCE = "windows"

_NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"


def _strip_ns(tag: str) -> str:
    return tag.split("}", 1)[-1] if "}" in tag else tag


def _node_to_dict(node: ElementTree.Element) -> Any:
    out: dict[str, Any] = {}
    for key, value in node.attrib.items():
        out[_strip_ns(key)] = value
    for child in node:
        tag = _strip_ns(child.tag)
        if tag == "Data":
            name = child.attrib.get("Name")
            if name:
                out[name] = child.text
                continue
        value = _node_to_dict(child)
        if value == {} and child.text:
            value = child.text
        out[tag] = value
    if not out and node.text:
        return node.text
    return out


def record_to_dict(xml: str) -> dict[str, Any]:
    """Convert one EVTX record's XML into the nested dict shape."""
    root = ElementTree.fromstring(xml)
    event: dict[str, Any] = {}
    for child in root:
        event[_strip_ns(child.tag)] = _node_to_dict(child)
    return {"Event": event}


def parse(path: Path | str, **_: Any) -> Iterator[Event]:
    try:
        from Evtx.Evtx import Evtx  # type: ignore[import-not-found]
    except ImportError as exc:  # pragma: no cover - depends on optional extra
        raise ImportError(
            "Reading .evtx directly needs the optional dependency 'python-evtx' "
            "(pip install python-evtx). Alternatively convert the file first: "
            "evtx_dump.py file.evtx > file.jsonl, then use --source windows."
        ) from exc

    with Evtx(str(path)) as log:
        for record in log.records():
            try:
                payload = record_to_dict(record.xml())
            except ElementTree.ParseError:
                continue
            event = event_from_record(payload)
            if event is not None:
                yield event
