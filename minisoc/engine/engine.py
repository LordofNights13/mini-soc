"""The detection engine: events in, detections out.

Three correlation strategies are supported, which between them cover most
entry-level SOC use cases:

``single``
    Every matching event is a detection. Good for "this should never happen"
    signals such as a new local user being created.

``threshold``
    N matching events for the same entity inside a time window. Windows are
    *non-overlapping*: once a detection fires the buffer for that entity is
    cleared, so a 1000-attempt brute force produces a handful of alerts rather
    than 996 duplicates.

``sequence``
    Ordered stages for the same entity inside a time window, e.g. five failed
    SSH logins followed by a success from the same source IP. This is what
    turns "noise" into "they got in".
"""

from __future__ import annotations

from collections import defaultdict, deque
from typing import Any, Iterable, Sequence

from ..models import Detection, Event
from .matcher import match_selection
from .rules import Rule


class Engine:
    def __init__(self, rules: Sequence[Rule]):
        self.rules = list(rules)

    # -- public API ----------------------------------------------------------

    def run(self, events: Iterable[Event]) -> list[Detection]:
        ordered = sorted(events, key=lambda e: e.timestamp)
        detections: list[Detection] = []
        for rule in self.rules:
            candidates = [e for e in ordered if self._applies(rule, e)]
            if not candidates:
                continue
            if rule.condition_type == "single":
                detections.extend(self._run_single(rule, candidates))
            elif rule.condition_type == "threshold":
                detections.extend(self._run_threshold(rule, candidates))
            else:
                detections.extend(self._run_sequence(rule, candidates))
        detections.sort(key=lambda d: (-_severity_score(d), d.timestamp))
        return detections

    # -- helpers -------------------------------------------------------------

    @staticmethod
    def _applies(rule: Rule, event: Event) -> bool:
        """Cheap pre-filter: right source, and (for non-sequence) right shape."""
        if rule.sources and event.source not in rule.sources:
            return False
        if rule.condition_type == "sequence":
            # Stage selections do the real filtering; rule.selection is optional.
            return match_selection(event, rule.selection)
        return match_selection(event, rule.selection)

    @staticmethod
    def _entity(rule: Rule, event: Event) -> dict[str, Any] | None:
        entity: dict[str, Any] = {}
        for key in rule.group_by:
            value = event.get(key)
            if value is None:
                return None  # cannot correlate on a missing key
            entity[key] = value
        return entity

    def _build(self, rule: Rule, events: list[Event], entity: dict[str, Any]) -> Detection:
        return Detection(
            rule_id=rule.id,
            title=rule.title,
            severity=rule.severity,
            timestamp=events[-1].timestamp,
            first_seen=events[0].timestamp,
            entity=entity,
            events=events,
            tactic=rule.tactic,
            technique=rule.technique,
            technique_name=rule.technique_name,
            description=rule.description,
            references=list(rule.references),
            report_fields=list(rule.report_fields),
        )

    # -- strategies ----------------------------------------------------------

    def _run_single(self, rule: Rule, events: list[Event]) -> list[Detection]:
        out = []
        for event in events:
            entity = self._entity(rule, event) if rule.group_by else {}
            if entity is None:
                continue
            out.append(self._build(rule, [event], entity))
        return out

    def _run_threshold(self, rule: Rule, events: list[Event]) -> list[Detection]:
        assert rule.window is not None
        buffers: dict[tuple, deque[Event]] = defaultdict(deque)
        out: list[Detection] = []
        for event in events:
            entity = self._entity(rule, event)
            if entity is None:
                continue
            key = tuple(entity.items())
            buffer = buffers[key]
            buffer.append(event)
            # Drop everything that fell out of the window.
            while buffer and event.timestamp - buffer[0].timestamp > rule.window:
                buffer.popleft()
            if len(buffer) >= rule.count:
                out.append(self._build(rule, list(buffer), entity))
                buffer.clear()  # non-overlapping windows
        return out

    def _run_sequence(self, rule: Rule, events: list[Event]) -> list[Detection]:
        assert rule.window is not None
        states: dict[tuple, _SequenceState] = {}
        out: list[Detection] = []

        for event in events:
            entity = self._entity(rule, event)
            if entity is None:
                continue
            key = tuple(entity.items())
            state = states.get(key)
            if state is None:
                state = states[key] = _SequenceState()

            # Expire a half-finished sequence before considering this event.
            if state.events and event.timestamp - state.events[0].timestamp > rule.window:
                state.reset()

            if not state.feed(rule, event):
                continue
            if state.stage_index >= len(rule.stages):
                out.append(self._build(rule, list(state.events), entity))
                state.reset()
        return out


class _SequenceState:
    """Progress of one entity through a sequence rule's stages."""

    def __init__(self) -> None:
        self.stage_index = 0
        self.hits = 0
        self.events: list[Event] = []

    def reset(self) -> None:
        self.stage_index = 0
        self.hits = 0
        self.events = []

    def feed(self, rule: Rule, event: Event) -> bool:
        """Consume an event; return True if it belongs to this sequence."""
        if self.stage_index >= len(rule.stages):
            return False

        stage = rule.stages[self.stage_index]
        if match_selection(event, stage.selection):
            self.events.append(event)
            self.hits += 1
            if self.hits >= stage.count:
                self.stage_index += 1
                self.hits = 0
            return True

        # Events for a stage that is already satisfied are context, not a
        # restart. A brute force does not politely stop failing once it has
        # failed five times -- it keeps going until it succeeds, and treating
        # those extra failures as a restart would mean the success never lines
        # up with a completed stage and the rule would never fire.
        for earlier in rule.stages[: self.stage_index]:
            if match_selection(event, earlier.selection):
                self.events.append(event)
                return True
        return False


def _severity_score(detection: Detection) -> int:
    from ..models import SEVERITY_ORDER

    return SEVERITY_ORDER.get(detection.severity, 0)
