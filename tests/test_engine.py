"""Correlation behaviour: threshold windows, sequence ordering, grouping."""

import pytest

from minisoc.engine import Engine, rule_from_dict
from tests.helpers import make_event

BRUTE_FORCE = {
    "id": "TEST-THRESHOLD",
    "title": "5 failures in a minute",
    "severity": "medium",
    "selection": {"event_type": "ssh_auth_failure"},
    "condition": {"type": "threshold", "group_by": ["src_ip"], "count": 5, "window": "60s"},
}

BRUTE_FORCE_SUCCESS = {
    "id": "TEST-SEQUENCE",
    "title": "failures then success",
    "severity": "critical",
    "condition": {
        "type": "sequence",
        "group_by": ["src_ip"],
        "window": "5m",
        "stages": [
            {"name": "failures", "count": 3, "selection": {"event_type": "ssh_auth_failure"}},
            {"name": "success", "selection": {"event_type": "ssh_auth_success"}},
        ],
    },
}


def run(rule_dict, events):
    return Engine([rule_from_dict(rule_dict)]).run(events)


def failures(count, ip="203.0.113.45", step=2, start=0):
    return [make_event(start + i * step, src_ip=ip) for i in range(count)]


# -- threshold ---------------------------------------------------------------


def test_threshold_fires_at_the_count():
    detections = run(BRUTE_FORCE, failures(5))
    assert len(detections) == 1
    assert detections[0].event_count == 5
    assert detections[0].entity == {"src_ip": "203.0.113.45"}


def test_threshold_does_not_fire_below_the_count():
    assert run(BRUTE_FORCE, failures(4)) == []


def test_threshold_respects_the_window():
    # 5 failures, but spread over 5 minutes: never 5 inside any 60s window.
    assert run(BRUTE_FORCE, failures(5, step=70)) == []


def test_threshold_groups_by_entity():
    events = failures(4, ip="10.0.0.1") + failures(4, ip="10.0.0.2")
    assert run(BRUTE_FORCE, events) == []
    events += failures(1, ip="10.0.0.1", start=9)
    detections = run(BRUTE_FORCE, events)
    assert len(detections) == 1
    assert detections[0].entity == {"src_ip": "10.0.0.1"}


def test_threshold_windows_do_not_overlap():
    """10 failures must yield 2 alerts, not 6 overlapping ones."""
    detections = run(BRUTE_FORCE, failures(10, step=1))
    assert len(detections) == 2
    assert all(d.event_count == 5 for d in detections)


def test_events_missing_the_group_key_are_ignored():
    events = failures(4) + [make_event(9, src_ip=None)]
    assert run(BRUTE_FORCE, events) == []


def test_unsorted_input_is_handled():
    detections = run(BRUTE_FORCE, list(reversed(failures(5))))
    assert len(detections) == 1
    assert detections[0].first_seen < detections[0].timestamp


# -- sequence ----------------------------------------------------------------


def test_sequence_fires_when_the_stages_complete_in_order():
    events = failures(3) + [make_event(10, event_type="ssh_auth_success", src_ip="203.0.113.45")]
    detections = run(BRUTE_FORCE_SUCCESS, events)
    assert len(detections) == 1
    assert detections[0].event_count == 4
    assert detections[0].events[-1].event_type == "ssh_auth_success"


def test_sequence_needs_the_full_stage_count():
    events = failures(2) + [make_event(10, event_type="ssh_auth_success", src_ip="203.0.113.45")]
    assert run(BRUTE_FORCE_SUCCESS, events) == []


def test_sequence_ignores_a_success_without_preceding_failures():
    events = [make_event(0, event_type="ssh_auth_success", src_ip="203.0.113.45")]
    assert run(BRUTE_FORCE_SUCCESS, events) == []


def test_sequence_respects_the_window():
    events = failures(3, step=1) + [
        make_event(3600, event_type="ssh_auth_success", src_ip="203.0.113.45")
    ]
    assert run(BRUTE_FORCE_SUCCESS, events) == []


def test_sequence_does_not_cross_entities():
    """Failures from one IP plus a success from another is not a compromise."""
    events = failures(3, ip="10.0.0.1") + [
        make_event(10, event_type="ssh_auth_success", src_ip="10.0.0.2")
    ]
    assert run(BRUTE_FORCE_SUCCESS, events) == []


def test_sequence_restarts_after_a_stalled_attempt():
    events = (
        failures(3, ip="10.0.0.1", step=1)
        + failures(3, ip="10.0.0.1", step=1, start=3600)
        + [make_event(3610, event_type="ssh_auth_success", src_ip="10.0.0.1")]
    )
    detections = run(BRUTE_FORCE_SUCCESS, events)
    assert len(detections) == 1
    assert detections[0].first_seen == events[3].timestamp


# -- single and ordering -----------------------------------------------------


def test_single_rule_fires_once_per_event():
    rule = {
        "id": "TEST-SINGLE",
        "title": "account created",
        "severity": "high",
        "selection": {"event_type": "user_added"},
    }
    events = [make_event(0, event_type="user_added"), make_event(5, event_type="user_added")]
    assert len(run(rule, events)) == 2


def test_source_filter_keeps_rules_off_foreign_events():
    rule = dict(BRUTE_FORCE, id="TEST-SOURCE", source="windows")
    assert run(rule, failures(5)) == []


def test_detections_are_sorted_by_severity_then_time():
    rules = [rule_from_dict(BRUTE_FORCE), rule_from_dict(BRUTE_FORCE_SUCCESS)]
    events = failures(5) + [make_event(11, event_type="ssh_auth_success", src_ip="203.0.113.45")]
    detections = Engine(rules).run(events)
    assert [d.severity for d in detections] == ["critical", "medium"]


def test_empty_input_is_not_an_error():
    assert run(BRUTE_FORCE, []) == []
