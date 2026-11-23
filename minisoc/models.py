"""Normalised event and detection models.

Every ingest parser converts its native log format into :class:`Event`, so the
rule engine never has to know whether a field came from an SSH log, a Sysmon
record or a Zeek connection log.
"""

from __future__ import annotations

from dataclasses import dataclass, field, fields
from datetime import datetime
from typing import Any


@dataclass
class Event:
    """A single normalised log record."""

    timestamp: datetime
    source: str
    event_type: str
    raw: str = ""
    host: str | None = None
    user: str | None = None
    src_ip: str | None = None
    src_port: int | None = None
    dest_ip: str | None = None
    dest_port: int | None = None
    process: str | None = None
    parent_process: str | None = None
    command_line: str | None = None
    extra: dict[str, Any] = field(default_factory=dict)

    def get(self, name: str) -> Any:
        """Look a field up by name: declared fields first, then ``extra``.

        Rules reference fields by name, so this is the only lookup path the
        engine uses. Unknown names return ``None`` instead of raising, which
        lets a rule written for Sysmon run harmlessly over SSH events.
        """
        if name in _EVENT_FIELDS:
            return getattr(self, name)
        return self.extra.get(name)

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for name in _EVENT_FIELDS:
            value = getattr(self, name)
            if value is None:
                continue
            out[name] = value.isoformat() if isinstance(value, datetime) else value
        out.update(self.extra)
        return out


_EVENT_FIELDS = frozenset(f.name for f in fields(Event) if f.name != "extra")


@dataclass
class Detection:
    """One rule firing on one entity (e.g. one source IP)."""

    rule_id: str
    title: str
    severity: str
    timestamp: datetime
    first_seen: datetime
    entity: dict[str, Any]
    events: list[Event]
    tactic: str = ""
    technique: str = ""
    technique_name: str = ""
    description: str = ""
    references: list[str] = field(default_factory=list)
    report_fields: list[str] = field(default_factory=list)

    @property
    def event_count(self) -> int:
        return len(self.events)

    @property
    def entity_label(self) -> str:
        """A short "who/where" label for the report.

        Correlated rules group by an entity, so that is the label. Single-event
        rules have no group_by, and an alert that just says "Local account
        created" without the host is useless on a shift, so fall back to the
        identifying fields of the triggering event.
        """
        if self.entity:
            return ", ".join(f"{k}={v}" for k, v in self.entity.items())
        if self.events:
            event = self.events[0]
            parts = [
                f"{name}={event.get(name)}"
                for name in ("host", "user", "src_ip", "process")
                if event.get(name) not in (None, "")
            ]
            if parts:
                return ", ".join(parts[:3])
        return "-"

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity,
            "timestamp": self.timestamp.isoformat(),
            "first_seen": self.first_seen.isoformat(),
            "entity": self.entity,
            "event_count": self.event_count,
            "tactic": self.tactic,
            "technique": self.technique,
            "technique_name": self.technique_name,
            "description": self.description,
            "references": list(self.references),
            "events": [e.to_dict() for e in self.events],
        }


SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
